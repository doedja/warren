//! Hub mode: client-facing HTTP CONNECT proxy + node control plane.
//!
//! Each node holds ONE yamux-multiplexed connection to the hub. The hub accepts
//! logical streams off it, distinguished by the first framed [`Greeting`]:
//!   - Control: the first stream; the node enrolls, then it carries Dial/Ping/Pong.
//!   - Data: one stream per proxied request, tagged with a conn_id, handed to the
//!     waiting client handler to splice.
//!
//! The node link is TLS by default (self-signed cert, fingerprint printed at
//! startup; `--no-tls` drops to plaintext for localhost). The client-facing
//! proxy auto-detects HTTP CONNECT, SOCKS5, and plain-HTTP on one port.

mod address;
mod geo;
mod gzip;
mod joins;
mod mesh;
mod pool;
#[cfg(test)]
mod rules;
mod session;

use std::borrow::Borrow;
use std::collections::{hash_map::Entry, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;
use std::{future::Future, pin::Pin};

use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use clap::Args;
use serde::{Deserialize, Serialize};
use tokio::io::{split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsAcceptor;

use warren_proto::{
    DataHello, Greeting, Hello, HelloReply, HubToNode, NodeId, NodeToHub, UdpDatagram,
    CLIENT_MIN_VERSION, DEVICE_DOMAIN, SELF_HOST,
};

use self::address::PublicIp;
use self::pool::Live;
use crate::conn::{prepare_link, Conn};
use crate::files;
use crate::identity;
use crate::mux::{self, MuxStream};
use crate::peers;
use crate::proxy;
use crate::socks5;
use crate::splice;
use crate::store::Store;
use crate::store::{AddUpstream, Joined, Joining, UpstreamCheck, UpstreamUpdate};
use crate::tls;
use crate::upstream::{self, UpstreamSpec};
use crate::wire::{read_msg, write_msg};

/// A node is skipped (tried only as last resort) once its consecutive-failure
/// count reaches this.
const UNHEALTHY_AT: u32 = 3;

/// How long a recorded failure keeps counting toward a node's health. A success
/// resets `fails` to 0 instantly; absent a success, recent failures expire after
/// this window so a node that simply stopped failing (or went idle) recovers its
/// health instead of sticking unhealthy until its next successful dial. Also
/// stops transient dead-target timeouts from pinning an otherwise-fine node red.
const HEALTH_WINDOW_SECS: i64 = 60;

/// Effective recent-failure count: the raw counter, or 0 once the last failure is
/// older than [`HEALTH_WINDOW_SECS`] (or there are no failures). Used everywhere
/// health is read (routing order, dashboard, metrics) so a stale counter neither
/// deprioritizes a recovered node nor shows it as unhealthy. Pure for testing.
fn effective_fails(raw: u32, last_fail: i64, now: i64) -> u32 {
    if raw == 0 || now.saturating_sub(last_fail) > HEALTH_WINDOW_SECS {
        0
    } else {
        raw
    }
}

/// Connections one exit carries for proxy clients while another one has room. When
/// none has, they get up to half of what it carries for devices.
const MAX_FOR_CLIENTS: u32 = 64;
/// Connections one exit carries for devices that picked it: whole computers, so
/// more. Below what its link can carry, see `mux`, which was 512 before 0.6.
const MAX_FOR_DEVICES: u32 = 1500;
const MAX_FOR_DEVICES_OLD: u32 = 400;

/// Cap on distinct hosts tracked per node before low-count entries are dropped.
const HOST_FAIL_CAP: usize = 256;

/// How long a sticky session keeps mapping to the same node after its last use.
const SESSION_TTL: Duration = Duration::from_secs(600);
/// Cap on tracked sessions before expired ones are swept.
const SESSION_CAP: usize = 10_000;
/// Cap on cached exit-IP geo lookups so rotating residential IPs cannot grow
/// hub memory without bound.
const GEO_CACHE_CAP: usize = 10_000;
/// The longest a check of an external proxy takes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
/// A check that takes longer than this makes way for another one. So eight run at
/// once, plus at most 60 that wait for a proxy that is slow or dead.
const PROBE_SLOT_TIME: Duration = Duration::from_secs(2);
/// How long somebody who tests an exit waits for its country.
const GEO_PATIENCE: Duration = Duration::from_secs(2);
/// An external proxy that passed a check at most this long (in seconds) before
/// the hub started is used at once. It's checked again right away all the same.
const RECENT_CHECK: i64 = 3600;
/// How long an external proxy may take to connect.
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// The same for one of which nobody has seen yet that it still works. It's more if
/// the last check took long.
const RECALLED_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
/// How often it's noted for the next start which proxies have begun to work, and
/// (every so many times) what else has changed about them.
const SAVE_CHECKS_EVERY: Duration = Duration::from_secs(60);
const SAVE_CHANGES_EVERY: u32 = 5;
/// A note about a proxy on which nothing has changed gets this old, in seconds.
const CHECK_NOTE_AGE: i64 = 900;

/// Bound on enrollment (control stream open + Hello) so a peer that finishes TLS
/// then stalls cannot pin a connection + driver task indefinitely.
const ENROLL_TIMEOUT: Duration = Duration::from_secs(20);

/// Minimum node protocol for UDP relay (UdpOpen landed in v5).
const UDP_MIN_VERSION: u16 = 5;
/// Minimum node protocol that understands the HubVersion self-update hint (v6).
const HUB_VERSION_MIN: u16 = 6;
/// Bound on a data stream sending its DataHello before we give up on it, so a
/// stream opened but never identified cannot leak a task + open stream.
const DATA_HELLO_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound on a proxy client's pre-tunnel handshake (peek + SOCKS5/HTTP
/// negotiation). Stops a client that connects then stalls from pinning a task +
/// socket. Does not bound the data splice that follows.
const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// One overall budget for trying all eligible exits for a client request.
/// Without it, N dead exits cost N per-exit timeouts and most clients give up
/// (around 30 s) before they ever see the clean 502 / SOCKS failure.
const ROUTE_DIAL_BUDGET: Duration = Duration::from_secs(30);
/// How often to look whether someone else wrote to the database.
const DATABASE_LOOK: Duration = Duration::from_secs(1);
/// How often to read the external proxies again, whatever that says.
const DATABASE_RELOAD: Duration = Duration::from_secs(30);
/// Where probes learn an exit's egress IP; overridable for networks that cannot
/// reach it (`--probe-url`).
const DEFAULT_PROBE_URL: &str = "http://api.ipify.org/";

#[derive(Args, Debug)]
pub struct HubArgs {
    /// Node-facing listen address (one multiplexed connection per node).
    #[arg(long, default_value = "0.0.0.0:7000")]
    pub listen: String,
    /// Client-facing proxy listen address (HTTP CONNECT).
    #[arg(long, default_value = "0.0.0.0:8000")]
    pub proxy_listen: String,
    /// SQLite database holding everything the hub remembers. Created if absent.
    /// Defaults to warren.db; with --info, to the installed hub's database.
    #[arg(long, env = "WARREN_DB")]
    pub db: Option<String>,
    /// Seed this enrollment token into the DB on startup (blank means unset).
    #[arg(long, env = "WARREN_ENROLL_TOKEN")]
    pub enroll_token: Option<String>,
    /// Seed this proxy username into the DB on startup (with --proxy-pass).
    #[arg(long, env = "WARREN_PROXY_USER")]
    pub proxy_user: Option<String>,
    /// Optional Basic-auth password required of proxy clients.
    #[arg(long, env = "WARREN_PROXY_PASS")]
    pub proxy_pass: Option<String>,
    /// Deprecated: TLS is on by default now. Accepted for compatibility, no effect.
    #[arg(long, default_value_t = false, hide = true)]
    pub tls: bool,
    /// Turn OFF TLS on the node link (plaintext). Use only on localhost or a tailnet.
    #[arg(long, default_value_t = false)]
    pub no_tls: bool,
    /// Persist the TLS cert under this dir so the fingerprint survives restarts.
    /// Without it, a fresh cert is generated each boot.
    #[arg(long, env = "WARREN_TLS_CERT_DIR")]
    pub tls_cert_dir: Option<String>,
    /// Serve the admin API + dashboard on this address (e.g. 127.0.0.1:9000).
    #[arg(long, env = "WARREN_ADMIN_LISTEN")]
    pub admin_listen: Option<String>,
    /// Bearer token required by the admin API.
    #[arg(long, env = "WARREN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    /// Disable the dashboard (which is on by default on :9000).
    #[arg(long, default_value_t = false)]
    pub no_dashboard: bool,
    /// Print hub info (addresses, tokens, join command) from the database and exit.
    /// Useful to recover setup details after the initial startup.
    #[arg(long, default_value_t = false)]
    pub info: bool,
    /// Public address nodes dial, shown in the dashboard (e.g. 1.2.3.4:7000).
    #[arg(long, env = "WARREN_PUBLIC_NODE_ADDR")]
    pub public_node_addr: Option<String>,
    /// Public proxy address, shown in the dashboard (e.g. 1.2.3.4:18080).
    #[arg(long, env = "WARREN_PUBLIC_PROXY_ADDR")]
    pub public_proxy_addr: Option<String>,
    /// Dashboard address to put in approval links, if devices reach it somewhere
    /// other than this host on the dashboard's port (e.g. https://warren.example.com).
    #[arg(long, env = "WARREN_PUBLIC_DASHBOARD_URL")]
    pub public_dashboard_url: Option<String>,
    /// Import proxies from this file at startup and a few seconds after it changes.
    #[arg(long, env = "WARREN_PROXY_FILE")]
    pub proxy_file: Option<String>,
    /// Plain HTTP URL used to determine upstream/device egress IP and location.
    #[arg(long, env = "WARREN_PROBE_URL", default_value = DEFAULT_PROBE_URL)]
    pub probe_url: String,
}

#[derive(Args, Debug)]
pub struct EnrollArgs {
    /// Friendly name for the node (informational).
    #[arg(long, default_value = "node")]
    pub name: String,
    /// The hub's database, if it isn't the installed one or ./warren.db.
    #[arg(long, env = "WARREN_DB")]
    pub db: Option<String>,
}

struct NodeEntry {
    id: NodeId,
    /// Friendly device name (without the disambiguating code suffix). Clients
    /// select a single device by putting this after a `+` in the proxy
    /// username, e.g. `user+phone`.
    name: String,
    /// Unix seconds when this control connection enrolled (for "up since").
    since: i64,
    tx: mpsc::UnboundedSender<HubToNode>,
    /// Consecutive dial failures (any target); reset to 0 on a successful dial.
    /// Read through [`effective_fails`] so failures older than the health window
    /// stop counting (see `last_fail`).
    fails: Arc<AtomicU32>,
    /// Unix seconds of the most recent dial failure. Paired with `fails` so a run
    /// of failures expires after [`HEALTH_WINDOW_SECS`] with no new failure,
    /// letting an idle or recovered node return to healthy.
    last_fail: Arc<AtomicI64>,
    /// Per-target-host consecutive failures. Lets routing prefer nodes that are
    /// still "fresh" on a given host (transport-level reachability). App-level
    /// blocks like 429/403 are inside the TLS tunnel and not observable here.
    host_fails: Arc<StdMutex<HashMap<String, u32>>>,
    load: Load,
    /// The node's reported protocol version. Routing gates version-specific
    /// features (e.g. UDP relay needs >= 5) so older nodes still serve TCP.
    protocol_version: u16,
    /// The node's binary version (semver, e.g. "0.4.0"), shown on the dashboard
    /// so an operator can spot nodes that need updating.
    agent_version: String,
    /// Public egress IP + geo, self-reported by the node (best-effort, may be
    /// empty until the first report arrives).
    info: Arc<StdMutex<NodeReport>>,
    /// Group label: the name of the enroll token this node joined with. Lets a
    /// client target every node in a group with `user-group-NAME`. None for nodes
    /// that joined without a token (admin-approved) or with an unnamed token.
    group: Option<String>,
    /// Host part of the device's address on the network.
    addr: Option<u16>,
    /// Does the device let others use its internet connection? Devices older
    /// than v7 always do. One that does not stays out of the pool but is still
    /// reachable by name.
    share: Arc<AtomicBool>,
    /// Unique per-connection sequence (not the stable node id). A reconnecting
    /// node keeps the same id but gets a fresh conn_seq, so the dead-peer reap of
    /// a stale half-open connection removes only its own entry, never the live
    /// reconnected one that shares the id.
    conn_seq: u64,
    /// The node's key fingerprint (same value the store keys approvals on). Lets a
    /// key revocation find and tear down this live link immediately.
    pubkey: String,
    /// Fired to force this link down (e.g. on key revocation). The connection
    /// task selects on it alongside its read/accept loops.
    shutdown: Arc<Notify>,
}

#[derive(Default, Clone)]
struct NodeReport {
    ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
    latency_ms: Option<u32>,
}

/// Runtime config independent of the CLI, so tests can drive the hub with
/// pre-bound listeners on ephemeral ports.
pub struct HubConfig {
    pub store: Arc<Store>,
    pub tls: Option<TlsAcceptor>,
    /// (listen addr, bearer token) for the admin API + dashboard.
    pub admin: Option<(String, String)>,
    pub public_node_addr: Option<String>,
    pub public_proxy_addr: Option<String>,
    /// Dashboard base URL to put in approval links.
    pub public_dashboard_url: Option<String>,
    pub fingerprint: Option<String>,
    /// Pre-bound UDP socket for the SOCKS5 UDP relay (shared across associations,
    /// demuxed by client IP). `None` disables UDP ASSOCIATE.
    pub udp_relay: Option<UdpSocket>,
    /// Optional health-result channel, primarily useful for tests and integrations.
    pub probe_results: Option<mpsc::UnboundedReceiver<(i64, Result<ProbeOk, String>)>>,
    /// Override the network probe for tests that must not access the public Internet.
    pub probe: Option<ProbeFn>,
    /// Override geo lookup for tests and deployments with a private geo database.
    pub geo_lookup: Option<GeoLookupFn>,
    /// Plain HTTP endpoint used by health probes and route tests.
    pub probe_target: ProbeTarget,
}

/// Async hook used to probe an upstream through its own tunnel.
pub type ProbeFn = Arc<
    dyn Fn(UpstreamSpec) -> Pin<Box<dyn Future<Output = Result<ProbeOk, String>> + Send>>
        + Send
        + Sync,
>;

/// A validated plain-HTTP probe endpoint. Probes speak raw HTTP/1.0 through
/// each exit's tunnel, so only `http://` without credentials is accepted; the
/// response body must be the caller's IP address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    host: String,
    port: u16,
    authority: String,
    path: String,
}

impl ProbeTarget {
    /// Parse and validate `--probe-url`; errors are shown at startup.
    pub fn parse(value: &str) -> Result<Self> {
        let uri: axum::http::Uri = value.parse().context("invalid probe URL")?;
        if uri.scheme_str() != Some("http") || uri.authority().is_none() {
            anyhow::bail!("probe URL must be an absolute plain HTTP URL");
        }
        let authority = uri.authority().unwrap();
        if authority.as_str().contains('@') {
            anyhow::bail!("probe URL must not include credentials");
        }
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| anyhow::anyhow!("probe URL must include a host"))?
            .to_string();
        let port = uri.port_u16().unwrap_or(80);
        if port == 0 {
            anyhow::bail!("probe URL port must be between 1 and 65535");
        }
        let path = uri
            .path_and_query()
            .map(|path| path.as_str())
            .unwrap_or("/");
        if path.contains('#') || path.chars().any(char::is_control) {
            anyhow::bail!("invalid probe URL path");
        }
        Ok(Self {
            host,
            port,
            authority: authority.as_str().to_string(),
            path: path.to_string(),
        })
    }
}
/// Async geo lookup hook; `None` means the address could not be located.
pub type GeoLookupFn =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = Option<GeoLocation>> + Send>> + Send + Sync>;
/// Country and city metadata associated with an exit IP.
pub type GeoLocation = (Option<String>, Option<String>);

/// A live UDP association: the channel that forwards client datagrams to the
/// node's relay stream, and the client's source address for replies.
struct UdpAssoc {
    /// Unique association id. Cleanup removes the map entry only if it still
    /// holds THIS association: two NAT'd clients share a client IP, so the
    /// second associate overwrites the first's entry, and the first's teardown
    /// must not delete the second's live routing.
    id: u64,
    /// Bounded so a client flooding faster than its node drains drops datagrams
    /// (UDP is lossy) instead of growing hub memory without limit.
    to_node: mpsc::Sender<UdpDatagram>,
    client_src: Arc<StdMutex<Option<SocketAddr>>>,
    /// Activity timestamp (idle close) + per-second rate counter.
    meter: Arc<StdMutex<AssocMeter>>,
}

/// Per-association queue depth from the demux to a node's relay stream.
const UDP_QUEUE_DEPTH: usize = 1024;
/// Close a UDP association after this long with no client datagrams (frees the
/// node stream + tasks for clients that vanish without closing their TCP conn).
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Per-association cap on client->target datagrams per second (amplification /
/// reflection guard). Excess datagrams are dropped (UDP is lossy).
const UDP_MAX_PPS: u32 = 2000;

/// Per-association activity + rate state, behind one lock.
struct AssocMeter {
    last_seen: Instant,
    window_start: Instant,
    count: u32,
}
impl AssocMeter {
    fn new(now: Instant) -> Self {
        AssocMeter {
            last_seen: now,
            window_start: now,
            count: 0,
        }
    }
    /// Record a datagram at `now`; returns false if it exceeds the per-second cap.
    fn allow(&mut self, now: Instant) -> bool {
        self.last_seen = now;
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count = 0;
        }
        self.count += 1;
        self.count <= UDP_MAX_PPS
    }
}

struct Hub {
    store: Arc<Store>,
    tls: Option<TlsAcceptor>,
    /// Where others reach the hub and its proxy, if that was given. Else see
    /// `public_ip`.
    public_node_addr: Option<String>,
    public_proxy_addr: Option<String>,
    public_ip: watch::Receiver<PublicIp>,
    /// Where to send people to approve a device: a configured URL, else the
    /// dashboard's port when it listens beyond localhost.
    dashboard: (Option<String>, Option<u16>),
    fingerprint: Option<String>,
    /// Actual ports bound by the hub for introspection/API.
    node_port: u16,
    proxy_port: u16,
    proxy_bind_addr: SocketAddr,
    /// Shared UDP relay socket (SOCKS5 UDP ASSOCIATE) + live associations keyed
    /// by client IP. The relay is reachable at the proxy address on UDP.
    udp_relay: Option<Arc<UdpSocket>>,
    udp_assoc: Mutex<HashMap<IpAddr, UdpAssoc>>,
    /// Shared, so that choosing among many doesn't keep others from connecting.
    nodes: Mutex<Arc<Vec<Arc<NodeEntry>>>>,
    /// Runtime metadata for imported exits; refreshes preserve counters by id.
    upstreams: Mutex<HashMap<i64, Arc<UpstreamRuntime>>>,
    probe: ProbeFn,
    probe_target: ProbeTarget,
    geo_lookup: GeoLookupFn,
    /// Exit-IP -> (country/city, last access), capped at [`GEO_CACHE_CAP`].
    geo_cache: Mutex<HashMap<String, (GeoLocation, Instant)>>,
    probe_slots: Arc<tokio::sync::Semaphore>,
    /// Serializes background probe tasks waiting for a `probe_slots` permit so
    /// a bulk import puts at most one background waiter ahead of an interactive
    /// `probe_one` in the FIFO semaphore queue.
    bg_probe_gate: Mutex<()>,
    /// conn_id -> (expected data-conn nonce, waker for the client). The nonce
    /// authenticates the data connection: only the node we sent the Dial to
    /// knows it, so a guessed conn_id alone cannot hijack the splice. The waker
    /// resolves to the stream, or the node's DialFailed reason.
    pending: Mutex<HashMap<u64, Ask>>,
    rr: AtomicUsize,
    conn_seq: AtomicU64,
    /// Sticky sessions: session key -> (node name, last use). A `user-session-K`
    /// proxy username keeps requests on the same device while it stays healthy.
    sessions: Mutex<HashMap<String, (String, Instant)>>,
    /// Cumulative bytes relayed per node id and per proxy user (in-memory).
    node_bytes: Mutex<HashMap<String, u64>>,
    user_bytes: Mutex<HashMap<String, u64>>,
    /// Per node id: (successful dials, total dials, last error reason). For the
    /// dashboard's success-rate + last-error display.
    node_stats: Mutex<NodeStats>,
    /// Concurrent node-link count per source IP. A node holds one link, so a flood
    /// of connections from one IP is abuse; capped to bound task/FD growth.
    node_conns: StdMutex<HashMap<IpAddr, u32>>,
    /// Highest enrollment timestamp accepted per node key fingerprint. A new
    /// Hello must be strictly newer, so a captured Hello cannot be replayed within
    /// the 120s skew window to displace the live link. In-memory: a hub restart
    /// reopens only the 120s window.
    last_auth: StdMutex<HashMap<String, u64>>,
    /// Devices that join for the first time.
    joins: joins::Joins,
}

/// Per node id -> (ok dials, total dials, last error). Aliased to keep the
/// `Hub` field readable (clippy::type_complexity).
type NodeStats = HashMap<String, (u32, u32, Option<String>)>;

/// What a pending dial resolves to: the node's data stream, or the reason the
/// node reported in DialFailed (so the dashboard shows the real error instead
/// of a generic "dial timed out").
type DialOutcome = Result<MuxStream, String>;

/// Where to send messages for one connected device.
type DeviceTx = mpsc::UnboundedSender<HubToNode>;

/// A device was asked for a data stream and hasn't answered yet.
struct Ask {
    nonce: u64,
    device: DeviceTx,
    answer: oneshot::Sender<DialOutcome>,
}

/// Exit metadata returned by a successful health probe.
#[derive(Clone, Debug, Default)]
pub struct ProbeOk {
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub latency_ms: Option<u32>,
}

impl ProbeOk {
    fn located(&self) -> bool {
        self.country.is_some() && self.city.is_some()
    }

    fn add_place(&mut self, (country, city): GeoLocation) {
        self.country = self.country.take().or(country);
        self.city = self.city.take().or(city);
    }
}

/// Ends a task that nobody needs any more.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UpstreamRuntime {
    stored: StdMutex<crate::store::StoredUpstream>,
    status: StdMutex<String>,
    exit: StdMutex<ProbeOk>,
    /// The task that finds out where the exit is.
    locating: StdMutex<Option<AbortOnDrop>>,
    last_checked: AtomicI64,
    last_error: StdMutex<Option<String>>,
    probe_fails: AtomicU32,
    /// In use because of a check before the hub started; neither checked nor used
    /// since.
    recalled: AtomicBool,
    next_probe_at: AtomicI64,
    probe_lock: Arc<Mutex<()>>,
    /// True while a background probe task is already queued or running for this
    /// upstream, preventing duplicate background tasks without holding
    /// `probe_lock` while waiting for a `probe_slots` permit.
    probe_queued: Arc<AtomicBool>,
    generation: AtomicU64,
    fails: Arc<AtomicU32>,
    last_fail: Arc<AtomicI64>,
    host_fails: Arc<StdMutex<HashMap<String, u32>>>,
    load: Load,
    dial_ok: AtomicU64,
    dial_total: AtomicU64,
    bytes: AtomicU64,
}

impl UpstreamRuntime {
    fn new(stored: crate::store::StoredUpstream) -> Self {
        let status = if stored.enabled {
            "pending"
        } else {
            "disabled"
        };
        Self {
            stored: StdMutex::new(stored),
            status: StdMutex::new(status.to_string()),
            exit: StdMutex::new(ProbeOk::default()),
            locating: StdMutex::new(None),
            last_checked: AtomicI64::new(0),
            last_error: StdMutex::new(None),
            probe_fails: AtomicU32::new(0),
            recalled: AtomicBool::new(false),
            next_probe_at: AtomicI64::new(0),
            probe_lock: Arc::new(Mutex::new(())),
            probe_queued: Arc::new(AtomicBool::new(false)),
            generation: AtomicU64::new(0),
            fails: Arc::new(AtomicU32::new(0)),
            last_fail: Arc::new(AtomicI64::new(0)),
            host_fails: Arc::new(StdMutex::new(HashMap::new())),
            load: Load::default(),
            dial_ok: AtomicU64::new(0),
            dial_total: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }
}

/// A typed identity shared by devices and external proxies.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ExitId {
    Node(NodeId),
    Upstream(i64),
}

#[derive(Clone)]
enum ExitDialer {
    Node {
        tx: mpsc::UnboundedSender<HubToNode>,
        protocol_version: u16,
    },
    Upstream {
        spec: UpstreamSpec,
        /// How long it may take to connect.
        patience: Duration,
    },
}

/// One lock-free routing snapshot of either kind of exit.
#[derive(Clone)]
struct ExitSnap {
    id: ExitId,
    name: String,
    #[allow(dead_code)]
    group: Option<String>,
    country: Option<String>,
    dialer: ExitDialer,
    fails: Arc<AtomicU32>,
    last_fail: Arc<AtomicI64>,
    host_fails: Arc<StdMutex<HashMap<String, u32>>>,
    load: Load,
}

/// How many connections an exit carries. Counted apart, so that a computer that
/// sends everything through one doesn't take the places of proxy clients.
#[derive(Clone, Default)]
struct Load {
    clients: Arc<AtomicU32>,
    devices: Arc<AtomicU32>,
}

/// On whose behalf a connection is made.
#[derive(Clone, Copy)]
enum For {
    Client,
    Device,
}

impl Load {
    fn total(&self) -> u32 {
        self.clients.load(Ordering::Relaxed) + self.devices.load(Ordering::Relaxed)
    }

    /// What decides between exits that work: the one with the fewest connections,
    /// but for clients those with [`MAX_FOR_CLIENTS`] come after all others.
    fn rank(&self, whom: For) -> (bool, u32) {
        let clients = self.clients.load(Ordering::Relaxed);
        let full = matches!(whom, For::Client) && clients >= MAX_FOR_CLIENTS;
        (full, self.total())
    }
}

impl ExitSnap {
    /// Reserve a place for one more connection. None if the exit is busy.
    fn slot(&self, whom: For) -> Option<mux::InFlightGuard> {
        let most = match &self.dialer {
            ExitDialer::Node {
                protocol_version, ..
            } if *protocol_version >= CLIENT_MIN_VERSION => MAX_FOR_DEVICES,
            _ => MAX_FOR_DEVICES_OLD,
        };
        let Load { clients, devices } = &self.load;
        let (count, limit) = match whom {
            For::Client => {
                let left = (most / 2).saturating_sub(devices.load(Ordering::Relaxed));
                (clients, left.max(MAX_FOR_CLIENTS))
            }
            // What clients took beyond their share isn't there any more.
            For::Device => {
                let left = (most + MAX_FOR_CLIENTS).saturating_sub(clients.load(Ordering::Relaxed));
                (devices, left.min(most))
            }
        };
        mux::InFlightGuard::try_new(count.clone(), limit)
    }
}

trait ExitIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> ExitIo for T {}
type BoxExitIo = Box<dyn ExitIo>;

/// An open connection through an exit, holding its in-flight slot until dropped.
struct Connected<S = BoxExitIo> {
    stream: S,
    exit: ExitSnap,
    _slot: mux::InFlightGuard,
}

fn upstream_routing_status(runtime: &UpstreamRuntime) -> String {
    let mut status = runtime.status.lock().unwrap();
    if *status == "degraded"
        && effective_fails(
            runtime.fails.load(Ordering::Relaxed),
            runtime.last_fail.load(Ordering::Relaxed),
            unix_now(),
        ) < UNHEALTHY_AT
    {
        *status = "healthy".to_string();
    }
    status.clone()
}

fn upstream_snap(
    runtime: &UpstreamRuntime,
    stored: crate::store::StoredUpstream,
    country: Option<String>,
) -> ExitSnap {
    let patience = if runtime.recalled.load(Ordering::Relaxed) {
        let before = runtime.exit.lock().unwrap().latency_ms.unwrap_or(0);
        Duration::from_millis(before as u64 * 2).clamp(RECALLED_DIAL_TIMEOUT, UPSTREAM_DIAL_TIMEOUT)
    } else {
        UPSTREAM_DIAL_TIMEOUT
    };
    ExitSnap {
        id: ExitId::Upstream(stored.id),
        name: stored.name,
        group: stored.group,
        country: country.or_else(|| runtime.exit.lock().unwrap().country.clone()),
        dialer: ExitDialer::Upstream {
            spec: stored.spec,
            patience,
        },
        fails: runtime.fails.clone(),
        last_fail: runtime.last_fail.clone(),
        host_fails: runtime.host_fails.clone(),
        load: runtime.load.clone(),
    }
}

/// RAII guard for [`UpstreamRuntime::probe_queued`], ensuring cancellation or
/// early returns never leave an upstream stuck un-probeable.
struct ProbeQueueGuard(Arc<AtomicBool>);

impl ProbeQueueGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag.clone()))
    }
}

impl Drop for ProbeQueueGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Insert an exit-IP geo entry, evicting oldest-used entries first so the cache
/// stays bounded at `cap` (same oldest-first policy as sticky sessions).
fn insert_geo_cache(
    cache: &mut HashMap<String, (GeoLocation, Instant)>,
    ip: String,
    geo: GeoLocation,
    cap: usize,
) {
    let now = Instant::now();
    if !cache.contains_key(&ip) && cache.len() >= cap {
        let mut by_age: Vec<(String, Instant)> = cache
            .iter()
            .map(|(k, (_, seen))| (k.clone(), *seen))
            .collect();
        by_age.sort_by_key(|(_, seen)| *seen);
        let evict = cache.len() - cap + 1;
        for (k, _) in by_age.iter().take(evict) {
            cache.remove(k);
        }
    }
    cache.insert(ip, (geo, now));
}

impl Hub {
    fn next_conn_id(&self) -> u64 {
        self.conn_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Where devices reach this hub, as far as that's known.
    fn node_addr(&self) -> Option<String> {
        self.public_addr(&self.public_node_addr, self.node_port)
    }

    /// Where others reach its proxy, as far as that's known.
    fn proxy_addr(&self) -> Option<String> {
        self.public_addr(&self.public_proxy_addr, self.proxy_port)
    }

    fn public_addr(&self, given: &Option<String>, port: u16) -> Option<String> {
        public_addr(given, self.public_ip.borrow().get(), port)
    }

    /// Where `ip` is, if that is known already.
    async fn known_place(&self, ip: &str) -> Option<GeoLocation> {
        let mut cache = self.geo_cache.lock().await;
        cache.get_mut(ip).map(|(geo, seen)| {
            *seen = Instant::now();
            geo.clone()
        })
    }

    /// Where `ip` is. What the service said is kept; if it can't be asked right
    /// now, this takes until it can.
    async fn place(&self, ip: &str) -> GeoLocation {
        if let Some(geo) = self.known_place(ip).await {
            return geo;
        }
        let geo = (self.geo_lookup)(ip.to_string()).await.unwrap_or_default();
        let mut cache = self.geo_cache.lock().await;
        insert_geo_cache(&mut cache, ip.to_string(), geo.clone(), GEO_CACHE_CAP);
        geo
    }

    /// Find out where an exit is whose address was just checked. An answer that
    /// takes longer than `patience` is added when it comes.
    async fn locate(
        self: &Arc<Self>,
        runtime: &Arc<UpstreamRuntime>,
        info: &mut ProbeOk,
        patience: Duration,
    ) {
        let Some(ip) = info.exit_ip.clone().filter(|_| !info.located()) else {
            return;
        };
        let (hub, exit) = (self.clone(), Arc::downgrade(runtime));
        let mut located = info.clone();
        let task = tokio::spawn(async move {
            located.add_place(hub.place(&ip).await);
            if let Some(runtime) = exit.upgrade() {
                let mut exit = runtime.exit.lock().unwrap();
                if exit.exit_ip.as_ref() == Some(&ip) {
                    exit.country = located.country.clone();
                    exit.city = located.city.clone();
                }
            }
            (located.country, located.city)
        });
        // One question per exit is enough, also when the service is silent.
        let previous = runtime
            .locating
            .lock()
            .unwrap()
            .replace(AbortOnDrop(task.abort_handle()));
        drop(previous);
        if let Ok(Ok(geo)) = timeout(patience, task).await {
            info.add_place(geo);
        }
    }

    /// Update injected health results without persisting transient health data.
    pub(crate) async fn record_probe(self: &Arc<Self>, id: i64, result: Result<ProbeOk, String>) {
        let Some(runtime) = self.upstreams.lock().await.get(&id).cloned() else {
            return;
        };
        let generation = runtime.generation.load(Ordering::Relaxed);
        let _ = self
            .finish_probe(&runtime, generation, result, GEO_PATIENCE)
            .await;
    }

    /// Note what a check found out, and where the exit is, waiting up to
    /// `patience` for an answer that isn't known yet.
    async fn finish_probe(
        self: &Arc<Self>,
        runtime: &Arc<UpstreamRuntime>,
        generation: u64,
        mut result: Result<ProbeOk, String>,
        patience: Duration,
    ) -> Result<ProbeOk, String> {
        let mut noted = result.clone();
        if let (Ok(info), Ok(noted)) = (&mut result, &mut noted) {
            if let Some(ip) = info.exit_ip.as_deref().filter(|_| !info.located()) {
                // Before the exit is updated, so that it never lacks a country it had.
                if let Some(geo) = self.known_place(ip).await {
                    info.add_place(geo.clone());
                    noted.add_place(geo);
                } else {
                    let before = runtime.exit.lock().unwrap().clone();
                    if before.exit_ip == info.exit_ip {
                        noted.add_place((before.country, before.city));
                    }
                }
            }
        }
        self.apply_probe_result(runtime, generation, noted).await;
        if let Ok(info) = &mut result {
            self.locate(runtime, info, patience).await;
        }
        result
    }

    /// Apply a finished probe's outcome to `runtime` if it is still the live
    /// entry at the same generation and remains enabled.
    ///
    /// A `pending` upstream has never passed a probe (and a recalled one none since
    /// the hub started), so there is no healthy
    /// state to protect from flapping — its first failure marks it `down`
    /// immediately so Prune can clear dead imports right away. A previously
    /// healthy or degraded upstream still requires `UNHEALTHY_AT` (3)
    /// consecutive probe failures before transitioning to `down`.
    ///
    /// Without a free file for the probe nothing was learnt, and it's due again.
    async fn apply_probe_result(
        &self,
        runtime: &Arc<UpstreamRuntime>,
        generation: u64,
        result: Result<ProbeOk, String>,
    ) {
        if matches!(&result, Err(error) if error == upstream::FULL) {
            return;
        }
        let current = self.upstreams.lock().await;
        let stored = runtime.stored.lock().unwrap();
        if !current
            .get(&stored.id)
            .is_some_and(|entry| Arc::ptr_eq(entry, runtime))
            || runtime.generation.load(Ordering::Relaxed) != generation
            || !stored.enabled
        {
            return;
        }
        runtime.last_checked.store(unix_now(), Ordering::Relaxed);
        let recalled = runtime.recalled.swap(false, Ordering::Relaxed);
        match result {
            Ok(info) => {
                runtime.probe_fails.store(0, Ordering::Relaxed);
                runtime.next_probe_at.store(
                    unix_now().saturating_add(270 + (rand::random::<u64>() % 61) as i64),
                    Ordering::Relaxed,
                );
                *runtime.exit.lock().unwrap() = info;
                *runtime.status.lock().unwrap() = if effective_fails(
                    runtime.fails.load(Ordering::Relaxed),
                    runtime.last_fail.load(Ordering::Relaxed),
                    unix_now(),
                ) >= UNHEALTHY_AT
                {
                    "degraded"
                } else {
                    "healthy"
                }
                .to_string();
                *runtime.last_error.lock().unwrap() = None;
            }
            Err(error) => {
                let failures = runtime
                    .probe_fails
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                let retry_minutes = match failures {
                    1 => 5,
                    2 => 10,
                    3 => 20,
                    _ => 30,
                };
                runtime
                    .next_probe_at
                    .store(unix_now() + retry_minutes * 60, Ordering::Relaxed);
                *runtime.last_error.lock().unwrap() = Some(error);
                let mut status = runtime.status.lock().unwrap();
                if *status == "pending" || recalled || failures >= UNHEALTHY_AT {
                    *status = "down".to_string();
                }
            }
        }
    }

    async fn upstream_name_exists(&self, name: &str) -> bool {
        self.store
            .list_upstreams()
            .map(|rows| rows.iter().any(|row| row.name.eq_ignore_ascii_case(name)))
            .unwrap_or(false)
    }

    /// Synchronize in-memory upstream runtimes with SQLite while preserving
    /// live counters and probe state for unchanged rows.
    ///
    /// Acquires `self.upstreams` before reading SQLite so a concurrent reload
    /// (such as the 30 s refresh timer) cannot apply an older DB snapshot after
    /// a newer mutation has already committed and reloaded.
    async fn reload_upstreams(&self) -> Result<()> {
        let mut current = self.upstreams.lock().await;
        let rows = self.store.list_upstreams()?;
        let mut seen = std::collections::HashSet::new();
        for stored in rows {
            let id = stored.id;
            seen.insert(id);
            if let Some(runtime) = current.get(&id) {
                let mut previous = runtime.stored.lock().unwrap();
                if *previous != stored {
                    runtime.generation.fetch_add(1, Ordering::Relaxed);
                    runtime.next_probe_at.store(0, Ordering::Relaxed);
                    if !stored.enabled {
                        *runtime.status.lock().unwrap() = "disabled".to_string();
                    } else if !previous.enabled || previous.spec != stored.spec {
                        *runtime.status.lock().unwrap() = "pending".to_string();
                        runtime.probe_fails.store(0, Ordering::Relaxed);
                        *runtime.exit.lock().unwrap() = ProbeOk::default();
                        *runtime.last_error.lock().unwrap() = None;
                        runtime.last_checked.store(0, Ordering::Relaxed);
                    }
                    *previous = stored;
                }
            } else {
                current.insert(id, Arc::new(UpstreamRuntime::new(stored)));
            }
        }
        current.retain(|id, _| seen.contains(id));
        Ok(())
    }

    /// Take up which checks were passed before this start, and return them all.
    async fn recall_checks(&self) -> Result<HashMap<i64, UpstreamCheck>> {
        let checks = self.store.upstream_checks()?;
        let now = unix_now();
        for (id, runtime) in self.upstreams.lock().await.iter() {
            let Some(check) = checks.get(id) else {
                continue;
            };
            // One in the future says nothing about its age.
            let recent = (0..=RECENT_CHECK).contains(&(now - check.checked));
            if !recent || !runtime.stored.lock().unwrap().enabled {
                continue;
            }
            *runtime.exit.lock().unwrap() = ProbeOk {
                exit_ip: check.exit_ip.clone(),
                country: check.country.clone(),
                city: check.city.clone(),
                latency_ms: check.latency_ms,
            };
            runtime.last_checked.store(check.checked, Ordering::Relaxed);
            runtime.recalled.store(true, Ordering::Relaxed);
            *runtime.status.lock().unwrap() = "healthy".to_string();
        }
        Ok(checks)
    }

    /// Note which proxies pass their checks. `saved` is what the store has. Without
    /// `with_changes`, only those that have no note yet get one.
    async fn save_checks(
        &self,
        saved: &mut HashMap<i64, UpstreamCheck>,
        with_changes: bool,
    ) -> Result<()> {
        let mut changes = Vec::new();
        {
            let upstreams = self.upstreams.lock().await;
            saved.retain(|id, _| upstreams.contains_key(id));
            for (id, runtime) in upstreams.iter() {
                let stored = runtime.stored.lock().unwrap().clone();
                let status = upstream_routing_status(runtime);
                let in_use = matches!(status.as_str(), "healthy" | "degraded");
                if in_use && runtime.probe_fails.load(Ordering::Relaxed) > 0 {
                    continue; // The last check it passed was noted, this one wasn't.
                }
                let passed = in_use.then(|| {
                    let exit = runtime.exit.lock().unwrap().clone();
                    UpstreamCheck {
                        exit_ip: exit.exit_ip,
                        country: exit.country,
                        city: exit.city,
                        latency_ms: exit.latency_ms,
                        checked: runtime.last_checked.load(Ordering::Relaxed),
                    }
                });
                let changed = match (&passed, saved.get(id)) {
                    (None, None) => false,
                    (Some(_), None) => true,
                    (None, Some(_)) => with_changes,
                    (Some(now), Some(then)) => {
                        with_changes
                            && (now.exit_ip != then.exit_ip
                                || now.country != then.country
                                || now.checked - then.checked >= CHECK_NOTE_AGE)
                    }
                };
                if changed {
                    changes.push((stored, passed));
                }
            }
        }
        // In parts, because everybody who logs in waits for each of them.
        for part in changes.chunks(1000) {
            let (store, part) = (self.store.clone(), part.to_vec());
            let part = tokio::task::spawn_blocking(move || {
                store.save_upstream_checks(&part).map(|()| part)
            })
            .await??;
            for (upstream, check) in part {
                match check {
                    Some(check) => saved.insert(upstream.id, check),
                    None => saved.remove(&upstream.id),
                };
            }
        }
        Ok(())
    }

    /// Take over the external proxies that another program writes to the database,
    /// or the one that watches `--proxy-file`, and check the new ones if `checks`.
    async fn follow_database(self: Arc<Self>, checks: bool) {
        let mut known = None;
        let mut changed = false;
        let mut reloaded = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(DATABASE_LOOK).await;
            let writes = self.store.writes_elsewhere().ok();
            // A long import writes again and again. Reading all of them each time
            // would hold up requests, so wait until it's done.
            let quiet = writes == known;
            changed |= !quiet;
            known = writes;
            if !(changed && quiet) && reloaded.elapsed() < DATABASE_RELOAD {
                continue;
            }
            if let Err(error) = self.reload_upstreams().await {
                tracing::warn!(%error, "failed to refresh upstreams from store");
            } else if changed && checks {
                self.probe_due().await;
            }
            changed = false;
            reloaded = tokio::time::Instant::now();
        }
    }

    /// Re-verify that `runtime` is still the live entry in `self.upstreams` and
    /// enabled before dialing, so queued probes for deleted or pruned upstreams
    /// never open network connections.
    async fn execute_probe(
        self: &Arc<Self>,
        runtime: &Arc<UpstreamRuntime>,
        deadline: tokio::time::Instant,
        patience: Duration,
    ) -> Result<ProbeOk, String> {
        let (spec, generation) = {
            let current = self.upstreams.lock().await;
            let stored = runtime.stored.lock().unwrap();
            if !current
                .get(&stored.id)
                .is_some_and(|entry| Arc::ptr_eq(entry, runtime))
            {
                return Err("upstream was removed".to_string());
            }
            if !stored.enabled {
                return Err("upstream is disabled".to_string());
            }
            (
                stored.spec.clone(),
                runtime.generation.load(Ordering::Relaxed),
            )
        };
        let result = tokio::time::timeout_at(deadline, (self.probe)(spec))
            .await
            .unwrap_or_else(|_| Err("probe timed out".to_string()));
        let patience =
            patience.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        self.finish_probe(runtime, generation, result, patience)
            .await
    }

    /// Interactive single-upstream probe (used by `/api/upstreams/:id/test` and
    /// `/api/test-route`). Acquires `probe_slots` before `probe_lock` (matching
    /// background probes' lock order and bypassing `bg_probe_gate`) so it is
    /// not starved behind a bulk import.
    async fn probe_one(
        self: &Arc<Self>,
        runtime: &Arc<UpstreamRuntime>,
    ) -> Result<ProbeOk, String> {
        let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
        let (_slot, _running) = tokio::time::timeout_at(deadline, async {
            let slot = self
                .probe_slots
                .acquire()
                .await
                .map_err(|error| error.to_string())?;
            let running = runtime.probe_lock.lock().await;
            Ok::<_, String>((slot, running))
        })
        .await
        .map_err(|_| "probe timed out".to_string())??;
        self.execute_probe(runtime, deadline, GEO_PATIENCE).await
    }

    async fn probe_due(self: &Arc<Self>) -> usize {
        self.start_probes(false).await
    }

    async fn start_probes(self: &Arc<Self>, force: bool) -> usize {
        let now = unix_now();
        let runtimes: Vec<_> = self.upstreams.lock().await.values().cloned().collect();
        let mut started = 0;
        for runtime in runtimes {
            if !runtime.stored.lock().unwrap().enabled
                || (!force && runtime.next_probe_at.load(Ordering::Relaxed) > now)
            {
                continue;
            }
            // Deduplicate queued background tasks via `probe_queued` rather than
            // holding `probe_lock` across the `probe_slots` wait, so interactive
            // `probe_one` calls on queued upstreams are never blocked on it.
            let Some(queued) = ProbeQueueGuard::try_acquire(&runtime.probe_queued) else {
                continue;
            };
            let hub = self.clone();
            started += 1;
            tokio::spawn(async move {
                let _queued = queued;
                let slot = {
                    let _gate = hub.bg_probe_gate.lock().await;
                    let Ok(slot) = hub.probe_slots.acquire().await else {
                        return;
                    };
                    slot
                };
                // Acquire `probe_lock` only after holding a slot (same order as
                // `probe_one`); if an interactive probe is already running for
                // this upstream, let it own the result instead of queuing.
                let Ok(_running) = runtime.probe_lock.try_lock() else {
                    return;
                };
                if !force && runtime.next_probe_at.load(Ordering::Relaxed) > unix_now() {
                    return;
                }
                // The next one in line needn't wait for the country.
                let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
                let mut check =
                    std::pin::pin!(hub.execute_probe(&runtime, deadline, Duration::ZERO));
                // Nor for one that doesn't answer.
                if timeout(PROBE_SLOT_TIME, &mut check).await.is_err() {
                    drop(slot);
                    let _ = check.await;
                }
            });
        }
        started
    }

    async fn record_exit_dial(&self, exit: &ExitSnap, ok: bool, reason: Option<&str>) {
        match exit.id {
            ExitId::Node(ref id) => self.record_dial(&id.0, ok, reason).await,
            ExitId::Upstream(id) => {
                if let Some(runtime) = self.upstreams.lock().await.get(&id) {
                    runtime.dial_total.fetch_add(1, Ordering::Relaxed);
                    let recalled = runtime.recalled.swap(false, Ordering::Relaxed);
                    if ok {
                        runtime.dial_ok.fetch_add(1, Ordering::Relaxed);
                        // Hold a single status guard across check-and-write so a
                        // concurrent `disabled`/`down` transition cannot be clobbered.
                        let mut status = runtime.status.lock().unwrap();
                        if runtime.probe_fails.load(Ordering::Relaxed) == 0
                            && matches!(status.as_str(), "healthy" | "degraded")
                        {
                            *status = "healthy".to_string();
                        }
                    } else {
                        *runtime.last_error.lock().unwrap() = reason.map(str::to_string);
                        let mut status = runtime.status.lock().unwrap();
                        if recalled && matches!(status.as_str(), "healthy" | "degraded") {
                            // It has to pass a check first, like any other.
                            *status = "pending".to_string();
                        } else if matches!(status.as_str(), "healthy" | "degraded")
                            && effective_fails(
                                runtime.fails.load(Ordering::Relaxed),
                                runtime.last_fail.load(Ordering::Relaxed),
                                unix_now(),
                            ) >= UNHEALTHY_AT
                        {
                            *status = "degraded".to_string();
                        }
                    }
                }
            }
        }
    }

    async fn add_exit_bytes(&self, exit: &ExitSnap, user: &str, n: u64) {
        let id = match &exit.id {
            ExitId::Node(id) => id.0.clone(),
            ExitId::Upstream(id) => id.to_string(),
        };
        if let ExitId::Upstream(upstream_id) = exit.id {
            if let Some(runtime) = self.upstreams.lock().await.get(&upstream_id) {
                runtime.bytes.fetch_add(n, Ordering::Relaxed);
            }
        }
        self.add_bytes(&id, user, n).await;
    }
    /// Force every live link whose key fingerprint is `pubkey` down. Returns how
    /// many were signalled. Called on key revocation so a captured session cannot
    /// keep proxying until the link drops on its own. No request that comes after
    /// this is sent to the device, also if its link takes a moment to end.
    async fn disconnect_node(&self, pubkey: &str) -> usize {
        let mut nodes = self.nodes.lock().await;
        let before = nodes.len();
        for e in nodes.iter().filter(|e| e.pubkey == pubkey) {
            e.shutdown.notify_one();
        }
        Arc::make_mut(&mut nodes).retain(|e| e.pubkey != pubkey);
        before - nodes.len()
    }

    fn rank_exits(&self, exits: &mut [ExitSnap], host: &str) {
        if !exits.is_empty() {
            let start = self.rr.fetch_add(1, Ordering::Relaxed) % exits.len();
            exits.rotate_left(start);
        }
        let now = unix_now();
        exits.sort_by_key(|exit| {
            route_rank(
                effective_fails(
                    exit.fails.load(Ordering::Relaxed),
                    exit.last_fail.load(Ordering::Relaxed),
                    now,
                ),
                host_fail_count(&exit.host_fails, host),
                exit.load.rank(For::Client),
            )
        });
    }

    async fn dial_exit(
        &self,
        exit: &ExitSnap,
        host: &str,
        port: u16,
        node_timeout: Duration,
    ) -> Result<BoxExitIo, String> {
        match &exit.dialer {
            ExitDialer::Node { tx, .. } => {
                let dial = |conn_id, nonce| HubToNode::Dial {
                    conn_id,
                    nonce,
                    host: host.to_string(),
                    port,
                };
                self.ask_device(tx, dial, node_timeout)
                    .await
                    .map(|stream| Box::new(stream) as BoxExitIo)
            }
            ExitDialer::Upstream { spec, patience } => {
                upstream::dial_for_client(spec, host, port, node_timeout.min(*patience))
                    .await
                    .map(|stream| Box::new(stream) as BoxExitIo)
                    .map_err(|error| error.to_string())
            }
        }
    }

    /// Have a device open a data stream back to us. Fails with the device's own
    /// reason, or as soon as its link ends.
    async fn ask_device(
        &self,
        tx: &mpsc::UnboundedSender<HubToNode>,
        request: impl FnOnce(u64, u64) -> HubToNode,
        wait: Duration,
    ) -> Result<MuxStream, String> {
        let conn_id = self.next_conn_id();
        let nonce = rand::random::<u64>();
        let (otx, orx) = oneshot::channel::<DialOutcome>();
        let ask = Ask {
            nonce,
            device: tx.clone(),
            answer: otx,
        };
        self.pending.lock().await.insert(conn_id, ask);
        let sent = tx.send(request(conn_id, nonce));
        let outcome = tokio::select! {
            // An answer that made it before the link ended still counts.
            biased;
            outcome = timeout(wait, orx) => match outcome {
                Ok(Ok(outcome)) => return outcome,
                Ok(Err(_)) => "the device went offline",
                Err(_) => "dial timed out",
            },
            () = tx.closed() => match sent {
                Ok(()) => "the device went offline",
                Err(_) => "dial send failed",
            },
        };
        self.pending.lock().await.remove(&conn_id);
        Err(outcome.to_string())
    }

    /// Dial `host:port` through the best exit, failing over to the next until one
    /// connects or the budget runs out. The error is the last exit's reason.
    async fn connect_via(
        &self,
        from: pool::Through,
        host: &str,
        port: u16,
        whom: For,
    ) -> Result<Connected, String> {
        const BUSY: &str = "every exit is busy";
        let mut last = match &from {
            pool::Through::Best(wanted) => wanted.nobody.clone(),
            pool::Through::This(_) => BUSY.to_string(),
        };
        let mut exits = pool::Candidates::new(self, from, host, whom);
        let deadline = tokio::time::Instant::now() + ROUTE_DIAL_BUDGET;
        let mut dialed = false;
        while let Some(exit) = exits.next().await {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(slot) = exit.slot(whom) else {
                if !dialed {
                    last = BUSY.to_string();
                }
                continue;
            };
            dialed = true;
            match self
                .dial_exit(&exit, host, port, remaining.min(Duration::from_secs(15)))
                .await
            {
                Ok(stream) => {
                    exit.fails.store(0, Ordering::Relaxed);
                    exit.host_fails.lock().unwrap().remove(host);
                    self.record_exit_dial(&exit, true, None).await;
                    return Ok(Connected {
                        stream,
                        exit,
                        _slot: slot,
                    });
                }
                // Nothing listening on that port of the device itself says nothing
                // about its internet connection; don't hold it against the exit.
                Err(reason) if host == SELF_HOST => last = reason,
                Err(reason) if reason == upstream::FULL => return Err(reason),
                Err(reason) => {
                    exit.fails.fetch_add(1, Ordering::Relaxed);
                    exit.last_fail.store(unix_now(), Ordering::Relaxed);
                    self.record_exit_dial(&exit, false, Some(&reason)).await;
                    let mut host_fails = exit.host_fails.lock().unwrap();
                    *host_fails.entry(host.to_string()).or_insert(0) += 1;
                    if host_fails.len() > HOST_FAIL_CAP {
                        host_fails.retain(|_, count| *count >= UNHEALTHY_AT);
                    }
                    tracing::debug!(exit = %exit.name, %host, "exit dial failed, failing over");
                    last = reason;
                }
            }
        }
        Err(last)
    }

    /// Open a UDP relay stream on the best exit that can carry UDP. UDP has no
    /// per-datagram failover; one device carries the whole association.
    async fn open_udp(
        &self,
        from: pool::Through,
        whom: For,
    ) -> Result<Connected<MuxStream>, String> {
        let exit = self.udp_exit(from).await?;
        let ExitDialer::Node { tx, .. } = &exit.dialer else {
            return Err("this exit cannot carry UDP".into());
        };
        let slot = exit
            .slot(whom)
            .ok_or_else(|| format!("{} is busy", exit.name))?;
        let open = |conn_id, nonce| HubToNode::UdpOpen { conn_id, nonce };
        let stream = self.ask_device(tx, open, Duration::from_secs(15)).await?;
        Ok(Connected {
            stream,
            exit,
            _slot: slot,
        })
    }

    /// Look up the sticky exit name for a session key if it is still within TTL.
    async fn session_node(&self, key: &str) -> Option<String> {
        let map = self.sessions.lock().await;
        map.get(key)
            .and_then(|(name, seen)| (seen.elapsed() < SESSION_TTL).then(|| name.clone()))
    }

    /// Record (or refresh) the node a session is stuck to.
    async fn set_session(&self, key: &str, name: &str) {
        let mut map = self.sessions.lock().await;
        if map.len() > SESSION_CAP {
            map.retain(|_, (_, seen)| seen.elapsed() < SESSION_TTL);
            // Still over (a client minting unique session keys faster than the
            // TTL expires them): the cap must be hard, so evict oldest-first.
            if map.len() > SESSION_CAP {
                let mut by_age: Vec<(String, Instant)> = map
                    .iter()
                    .map(|(k, (_, seen))| (k.clone(), *seen))
                    .collect();
                by_age.sort_by_key(|(_, seen)| *seen);
                for (k, _) in by_age.iter().take(map.len() - SESSION_CAP) {
                    map.remove(k);
                }
            }
        }
        map.insert(key.to_string(), (name.to_string(), Instant::now()));
    }

    /// Add relayed bytes to the per-node and per-user counters.
    async fn add_bytes(&self, node_id: &str, user: &str, n: u64) {
        if n == 0 {
            return;
        }
        *self
            .node_bytes
            .lock()
            .await
            .entry(node_id.to_string())
            .or_insert(0) += n;
        if !user.is_empty() {
            *self
                .user_bytes
                .lock()
                .await
                .entry(user.to_string())
                .or_insert(0) += n;
        }
    }
    /// Record a dial outcome for a node: bumps total, bumps ok on success, sets
    /// the last error reason on failure. Feeds the dashboard success-rate column.
    async fn record_dial(&self, node_id: &str, ok: bool, reason: Option<&str>) {
        let mut m = self.node_stats.lock().await;
        let e = m.entry(node_id.to_string()).or_insert((0, 0, None));
        e.1 = e.1.saturating_add(1);
        if ok {
            e.0 = e.0.saturating_add(1);
        } else {
            e.2 = reason.map(str::to_string);
        }
    }
    async fn add_node(&self, e: NodeEntry) {
        let mut nodes = self.nodes.lock().await;
        displace_and_push(Arc::make_mut(&mut nodes), Arc::new(e));
    }
    async fn remove_node(&self, id: &NodeId, conn_seq: u64) {
        // Only purge the per-id byte/stat counters once the node is fully gone.
        // A stale half-open connection timing out must not wipe the live
        // reconnected connection's counters (they share the id).
        let id_still_present = {
            let mut nodes = self.nodes.lock().await;
            remove_conn(Arc::make_mut(&mut nodes), id, conn_seq)
        };
        if !id_still_present {
            self.node_bytes.lock().await.remove(&id.0);
            self.node_stats.lock().await.remove(&id.0);
        }
    }
    /// A device says it could not connect. Counts only from the device that was
    /// asked: the numbers are easy to guess.
    async fn dial_failed(&self, from: &DeviceTx, conn_id: u64, reason: String) {
        let mut pending = self.pending.lock().await;
        if pending
            .get(&conn_id)
            .is_some_and(|ask| ask.device.same_channel(from))
        {
            if let Some(ask) = pending.remove(&conn_id) {
                let _ = ask.answer.send(Err(reason));
            }
        }
    }
    async fn list_node_info(&self) -> Vec<NodeInfo> {
        let bytes = self.node_bytes.lock().await.clone();
        let stats = self.node_stats.lock().await.clone();
        self.nodes
            .lock()
            .await
            .iter()
            .map(|n| {
                let r = n.info.lock().unwrap().clone();
                let (ok, total, last_error) = stats.get(&n.id.0).cloned().unwrap_or((0, 0, None));
                let success_rate = success_pct(ok.into(), total.into());
                NodeInfo {
                    id: n.id.0.clone(),
                    name: n.name.clone(),
                    fails: effective_fails(
                        n.fails.load(Ordering::Relaxed),
                        n.last_fail.load(Ordering::Relaxed),
                        unix_now(),
                    ),
                    since: n.since,
                    ip: r.ip,
                    country: r.country,
                    city: r.city,
                    latency_ms: r.latency_ms,
                    bytes: bytes.get(&n.id.0).copied().unwrap_or(0),
                    success_rate,
                    dials: total,
                    last_error,
                    version: n.agent_version.clone(),
                    group: n.group.clone(),
                }
            })
            .collect()
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Success rate as a percent, or None until at least one dial has been tried
/// (avoids divide-by-zero and shows a dash in the dashboard for fresh nodes).
fn success_pct(ok: u64, total: u64) -> Option<f64> {
    (total > 0).then_some((ok as f64 / total as f64) * 100.0)
}

/// Random lowercase-alnum token (32 chars).
fn gen_token() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..32)
        .map(|_| {
            let c: u8 = rng.gen_range(0u8..36);
            if c < 10 {
                (b'0' + c) as char
            } else {
                (b'a' + (c - 10)) as char
            }
        })
        .collect()
}

/// Directory that holds the db, used as the default TLS cert location so the
/// fingerprint persists next to the rest of the hub's state.
fn db_parent_dir(db: &str) -> String {
    std::path::Path::new(db)
        .parent()
        .map(|p| {
            if p.as_os_str().is_empty() {
                ".".to_string()
            } else {
                p.to_string_lossy().into_owned()
            }
        })
        .unwrap_or_else(|| ".".to_string())
}

/// Where the installer lives. Also what the dashboard and the device commands use.
pub const INSTALL_SH: &str = "https://raw.githubusercontent.com/doedja/warren/main/install.sh";
pub const INSTALL_PS1: &str = "https://raw.githubusercontent.com/doedja/warren/main/install.ps1";

/// What the hub prints when it starts, and again for `warren hub --info`.
struct Banner<'a> {
    proxy_addr: Option<&'a str>,
    proxy_login: Option<(&'a str, &'a str)>,
    node_addr: Option<&'a str>,
    token: &'a str,
    tls_on: bool,
    fingerprint: Option<&'a str>,
    admin_addr: Option<&'a str>,
    admin_token: Option<&'a str>,
    dashboard_url: Option<&'a str>,
    addr_inferred: bool,
    /// The address isn't known, but it's still being asked for.
    asking: bool,
    db_path: &'a str,
    /// `--info`: also show the parts only needed for manual setups.
    details: bool,
}

/// Host part of `host:port`, brackets kept for IPv6.
fn host_part(addr: &str) -> &str {
    addr.rsplit_once(':').map_or(addr, |(host, _)| host)
}

impl Banner<'_> {
    /// Dashboard link that signs in by itself. The password follows `#`, so the
    /// browser never sends it as part of a URL.
    fn dashboard(&self) -> Option<String> {
        let listen = self.admin_addr?;
        let base = match self.dashboard_url {
            Some(url) => url.to_string(),
            None => {
                let (host, port) = listen.rsplit_once(':').unwrap_or((listen, "9000"));
                let public = self.proxy_addr.or(self.node_addr).map(host_part);
                let host = match host {
                    "0.0.0.0" | "[::]" => public.unwrap_or("localhost"),
                    host => host,
                };
                format!("http://{host}:{port}")
            }
        };
        Some(match self.admin_token {
            Some(token) => format!("{base}/#key={token}"),
            None => base,
        })
    }

    fn print(&self) {
        println!("\n  warren hub is ready\n");
        match self.dashboard() {
            Some(url) => println!("  dashboard    {url}"),
            None => println!("  dashboard    off (--no-dashboard)"),
        }
        match self.node_addr {
            Some(addr) => {
                let code =
                    crate::joincode::encode(addr, self.tls_on, self.fingerprint, Some(self.token));
                println!("  add device   curl -fsSL {INSTALL_SH} | sh -s -- up {code}");
                println!("               (Windows or a phone: open the dashboard)");
            }
            None if self.asking => println!(
                "  add device   the command follows as soon as this hub knows its public address,\n               \
                 or set --public-node-addr HOST:PORT"
            ),
            None => println!("  add device   set --public-node-addr HOST:PORT to get a command"),
        }
        match (self.proxy_addr, self.proxy_login) {
            (Some(addr), Some((user, pass))) => {
                println!("  proxy        http://{user}:{pass}@{addr}")
            }
            (Some(addr), None) => println!("  proxy        http://{addr}"),
            (None, _) => {}
        }
        println!();
        if self.details {
            println!("  enroll token  {}", self.token);
            println!(
                "  fingerprint   {}\n",
                self.fingerprint.unwrap_or("(no TLS)")
            );
        }
        if let Some(host) = self
            .proxy_addr
            .map(host_part)
            .filter(|_| self.addr_inferred)
        {
            println!(
                "  {host} was detected automatically. If devices can't reach the hub there, set"
            );
            println!("  --public-node-addr and --public-proxy-addr.");
        }
        if !self.details {
            let db = std::fs::canonicalize(self.db_path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| self.db_path.to_string());
            // The form Windows resolves a path to, which nobody would type.
            let db = db.strip_prefix(r"\\?\").unwrap_or(&db);
            if db == SERVICE_DB {
                println!("  show this again: sudo warren hub --info");
            } else {
                println!("  show this again: warren hub --info --db {db}");
            }
        }
        println!();
    }
}

/// Database of a hub installed as a service.
pub const SERVICE_DB: &str = "/var/lib/warren/warren.db";

/// The database admin commands work on when none is given: one in this
/// directory, else the installed hub's. (Its directory is private to root, so
/// look for the service rather than the file.)
pub fn default_db() -> String {
    let local = std::path::Path::new("warren.db");
    let service = std::path::Path::new("/etc/systemd/system/warren-hub.service");
    if !local.exists() && (service.exists() || std::path::Path::new(SERVICE_DB).exists()) {
        return SERVICE_DB.to_string();
    }
    "warren.db".to_string()
}

/// Open the hub's database for an admin command, pointing at sudo when that is
/// what's missing.
pub fn open_db(db: Option<String>) -> Result<(Store, String)> {
    let db = db.unwrap_or_else(default_db);
    if db == SERVICE_DB && std::fs::metadata(&db).is_err() {
        anyhow::bail!("can't open the hub's database at {db}; run this on the hub with sudo");
    }
    let store = Store::open(&db).with_context(|| format!("open {db}"))?;
    Ok((store, db))
}

/// Sentinel stored under the `admin_listen` settings key when the hub starts
/// with the dashboard disabled, so `--info` distinguishes "disabled" from an
/// older database that never recorded the address.
const ADMIN_LISTEN_OFF: &str = "off";

pub async fn run(mut args: HubArgs) -> Result<()> {
    // Compose passes unset optional variables as empty strings (`${VAR:-}`), and
    // values read from files often end in a newline, so blank means unset.
    // Credentials are kept verbatim; everything else is trimmed.
    let trimmed = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let non_blank = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    args.enroll_token = trimmed(args.enroll_token);
    args.tls_cert_dir = trimmed(args.tls_cert_dir);
    args.admin_listen = trimmed(args.admin_listen);
    args.public_node_addr = trimmed(args.public_node_addr);
    args.public_proxy_addr = trimmed(args.public_proxy_addr);
    args.public_dashboard_url =
        trimmed(args.public_dashboard_url).map(|url| url.trim_end_matches('/').to_string());
    args.proxy_user = non_blank(args.proxy_user);
    args.proxy_pass = non_blank(args.proxy_pass);
    args.admin_token = non_blank(args.admin_token);

    // Handle --info flag: print banner from DB and exit
    if args.info {
        let (store, db_path) = open_db(args.db)?;

        // Retrieve stored values
        let public_node_addr = args
            .public_node_addr
            .or_else(|| store.get_setting("public_node_addr").ok().flatten());
        let public_proxy_addr = args
            .public_proxy_addr
            .or_else(|| store.get_setting("public_proxy_addr").ok().flatten());
        let enroll_token = store
            .list_tokens()
            .ok()
            .and_then(|t| t.first().map(|(tok, _, _)| tok.clone()))
            .unwrap_or_else(|| "(none)".to_string());
        let admin_token = args
            .admin_token
            .or_else(|| store.get_setting("admin_token").ok().flatten());
        let proxy_creds = store.first_user().ok().flatten();
        let addr_inferred = store
            .get_setting("addr_inferred")
            .ok()
            .flatten()
            .map(|s| s == "true")
            .unwrap_or(false);

        // Check if TLS is enabled (default is on)
        let tls_on = !args.no_tls;
        let fingerprint = if tls_on {
            let cert_dir = args.tls_cert_dir.unwrap_or_else(|| db_parent_dir(&db_path));
            tls::load_fingerprint_from_dir(&cert_dir).ok()
        } else {
            None
        };

        // Dashboard address: CLI override > persisted startup choice > legacy default.
        let admin_addr = if args.no_dashboard {
            None
        } else if let Some(listen) = args.admin_listen {
            Some(listen)
        } else {
            match store.get_setting("admin_listen").ok().flatten().as_deref() {
                Some(ADMIN_LISTEN_OFF) => None,
                Some(saved) if !saved.is_empty() => Some(saved.to_string()),
                _ => Some("0.0.0.0:9000".to_string()),
            }
        };

        Banner {
            proxy_addr: public_proxy_addr.as_deref(),
            proxy_login: proxy_creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
            node_addr: public_node_addr.as_deref(),
            token: &enroll_token,
            tls_on,
            fingerprint: fingerprint.as_deref(),
            admin_addr: admin_addr.as_deref(),
            admin_token: admin_token.as_deref(),
            dashboard_url: args.public_dashboard_url.as_deref(),
            addr_inferred,
            asking: false,
            db_path: &db_path,
            details: true,
        }
        .print();
        return Ok(());
    }
    let db_path = args.db.take().unwrap_or_else(|| "warren.db".to_string());

    let node_listener = TcpListener::bind(&args.listen).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            anyhow::anyhow!(
                "Port {} already in use. Change with --listen",
                args.listen.split(':').next_back().unwrap_or("?")
            )
        } else {
            anyhow::anyhow!("Failed to bind node listener {}: {}", args.listen, e)
        }
    })?;
    let proxy_listener = TcpListener::bind(&args.proxy_listen).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            anyhow::anyhow!(
                "Port {} already in use. Change with --proxy-listen",
                args.proxy_listen.split(':').next_back().unwrap_or("?")
            )
        } else {
            anyhow::anyhow!("Failed to bind proxy listener {}: {}", args.proxy_listen, e)
        }
    })?;

    // TLS is on by default; --no-tls drops to plaintext for localhost/tailnet.
    // The cert is persisted (next to the db unless --tls-cert-dir is given) so
    // the fingerprint stays stable across restarts and pinned nodes keep working.
    let tls_on = !args.no_tls;
    let (tls, fingerprint) = if tls_on {
        let cert_dir = args
            .tls_cert_dir
            .clone()
            .unwrap_or_else(|| db_parent_dir(&db_path));
        let (acceptor, fp) = tls::server_acceptor_from_dir(&cert_dir)?;
        tracing::info!(fingerprint = %fp, cert_dir = %cert_dir, "TLS on (node link)");
        (Some(acceptor), Some(fp))
    } else {
        tracing::warn!("node link is PLAINTEXT (--no-tls); use only on localhost or a tailnet");
        (None, None)
    };

    let store = Arc::new(
        Store::open(&db_path).map_err(|e| {
            // Check if it's a permission/write error
            let err_str = e.to_string().to_lowercase();
            if err_str.contains("permission") || err_str.contains("read-only") || err_str.contains("unable to open") {
                anyhow::anyhow!(
                    "Cannot write to database at {}. Check directory permissions or use --db with a writable path",
                    db_path
                )
            } else {
                anyhow::anyhow!("Failed to open database {}: {}", db_path, e)
            }
        })?
    );

    // Extract actual bound ports for API introspection.
    let node_port = node_listener.local_addr()?.port();
    let proxy_port = proxy_listener.local_addr()?.port();

    // Where others reach the hub. What wasn't given is looked up meanwhile.
    let (public_node_addr, public_proxy_addr) = (args.public_node_addr, args.public_proxy_addr);
    let given = public_node_addr.is_some() && public_proxy_addr.is_some();
    let asked = [PublicIp::Asked, PublicIp::Unknown][given as usize];
    let (told, public_ip) = watch::channel(asked);
    if !given {
        tokio::spawn(address::find(told, address::ask));
    }

    // The token printed at startup: the one supplied, else one already stored.
    let enroll_token = match args.enroll_token.take() {
        Some(tok) => {
            store.add_token(&tok, "cli")?;
            tok
        }
        None => match store.list_tokens()?.into_iter().next() {
            Some((tok, _, _)) => tok,
            None => {
                // No token supplied and none stored yet: mint one so a fresh hub
                // is usable without inventing a secret. Rotate with `warren enroll`.
                let tok = gen_token();
                store.add_token(&tok, "auto")?;
                tok
            }
        },
    };
    // Seed a proxy login. If none is given and none exists yet, generate one so
    // a fresh hub is immediately usable; the operator can change it later.
    let mut printed_login: Option<(String, String)> = None;
    match (&args.proxy_user, &args.proxy_pass) {
        (Some(u), Some(p)) => store.add_user(u, p)?,
        _ if !store.auth_required().unwrap_or(false) => {
            let (u, p) = ("warren".to_string(), gen_token());
            store.add_user(&u, &p)?;
            printed_login = Some((u, p));
        }
        _ => {}
    }

    // Start proxy file watcher AFTER seeding the proxy login above so a fresh
    // zero-flag or --proxy-user/--proxy-pass hub has a user in SQLite before
    // the initial import checks the open-relay guard.
    if let Some(proxy_file) = args.proxy_file.clone() {
        let db_path = db_path.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::proxy_cli::spawn_proxy_file_watch(
                db_path,
                proxy_file,
                crate::upstream::Scheme::Http,
            )
            .await
            {
                tracing::error!(error = %e, "proxy file watcher failed");
            }
        });
    }

    // The dashboard is on unless turned off. Its password is the one given (and
    // kept for next time), the one from before, or a new one.
    let admin = if args.no_dashboard {
        None
    } else {
        let stored = store.get_setting("admin_token")?;
        let given = args.admin_token.is_some();
        let token = args
            .admin_token
            .or(stored.clone())
            .unwrap_or_else(gen_token);
        if given || stored.is_none() {
            store.set_setting("admin_token", &token)?;
        }
        let listen = args.admin_listen;
        Some((listen.unwrap_or_else(|| "0.0.0.0:9000".into()), token))
    };

    // Persist the effective dashboard listen address (or "off" when disabled)
    // so `warren hub --info --db PATH` reports the real address instead of
    // assuming the default :9000.
    match &admin {
        Some((listen, _)) => store.set_setting("admin_listen", listen)?,
        None => store.set_setting("admin_listen", ADMIN_LISTEN_OFF)?,
    }

    // Reject unsupported probe endpoints before opening listeners.
    let probe_target = ProbeTarget::parse(&args.probe_url)?;

    // The startup banner needs the address, the rest of the hub doesn't wait for it.
    let announcement = Announcement {
        store: store.clone(),
        node_addr: (public_node_addr.clone(), node_port),
        proxy_addr: (public_proxy_addr.clone(), proxy_port),
        printed_login,
        enroll_token,
        fingerprint: fingerprint.clone(),
        admin: admin.clone(),
        dashboard_url: args.public_dashboard_url.clone(),
        db_path: db_path.clone(),
    };
    let (shown, announced) = oneshot::channel();
    tokio::spawn(announcement.make(public_ip.clone(), shown));

    // UDP relay shares the proxy address (UDP namespace), so clients send UDP
    // datagrams to the same host:port they use for the proxy. Best-effort: if the
    // bind fails, UDP ASSOCIATE is simply unavailable.
    let udp_relay = match UdpSocket::bind(&args.proxy_listen).await {
        Ok(u) => Some(u),
        Err(e) => {
            tracing::warn!(error = %e, addr = %args.proxy_listen, "UDP relay bind failed; UDP ASSOCIATE disabled");
            None
        }
    };

    let cfg = HubConfig {
        store,
        tls,
        admin,
        public_node_addr,
        public_proxy_addr,
        public_dashboard_url: args.public_dashboard_url,
        fingerprint,
        udp_relay,
        probe_results: None,
        probe: None,
        geo_lookup: None,
        probe_target,
    };
    files::allow_many();
    serve(node_listener, proxy_listener, cfg, public_ip, announced).await
}

/// What the hub prints when it starts.
struct Announcement {
    store: Arc<Store>,
    /// As far as they were given, with the ports.
    node_addr: (Option<String>, u16),
    proxy_addr: (Option<String>, u16),
    /// The proxy password is shown in full only when it was just generated; after
    /// that, `--info` and the dashboard have it.
    printed_login: Option<(String, String)>,
    enroll_token: String,
    fingerprint: Option<String>,
    admin: Option<(String, String)>,
    dashboard_url: Option<String>,
    db_path: String,
}

impl Announcement {
    /// Print the banner once the public address is known, or without it if that
    /// takes long. Then it's printed again when the address has arrived.
    async fn make(self, mut public_ip: watch::Receiver<PublicIp>, shown: oneshot::Sender<()>) {
        let ip = address::known(&public_ip).await;
        self.show(ip);
        let _ = shown.send(());
        if ip.is_some() {
            return;
        }
        // This fails if nobody asks because all was given.
        let arrives = public_ip.wait_for(|ip| ip.get().is_some());
        if arrives.await.is_ok() {
            self.show(address::known(&public_ip).await);
        }
    }

    fn show(&self, ip: Option<IpAddr>) {
        let node_addr = public_addr(&self.node_addr.0, ip, self.node_addr.1);
        let proxy_addr = public_addr(&self.proxy_addr.0, ip, self.proxy_addr.1);
        if let Some(ip) = ip {
            tracing::info!(%ip, "detected public IP");
        }
        // For `--info` and `warren enroll`.
        if let Err(error) = self.keep(ip.is_some(), &node_addr, &proxy_addr) {
            tracing::warn!(%error, "could not store the public address");
        }
        Banner {
            proxy_addr: proxy_addr.as_deref(),
            proxy_login: self
                .printed_login
                .as_ref()
                .map(|(u, p)| (u.as_str(), p.as_str())),
            node_addr: node_addr.as_deref(),
            token: &self.enroll_token,
            tls_on: self.fingerprint.is_some(),
            fingerprint: self.fingerprint.as_deref(),
            admin_addr: self.admin.as_ref().map(|(addr, _)| addr.as_str()),
            admin_token: self.admin.as_ref().map(|(_, token)| token.as_str()),
            dashboard_url: self.dashboard_url.as_deref(),
            addr_inferred: ip.is_some(),
            asking: ip.is_none(),
            db_path: &self.db_path,
            details: false,
        }
        .print();
    }

    fn keep(
        &self,
        inferred: bool,
        node_addr: &Option<String>,
        proxy_addr: &Option<String>,
    ) -> Result<()> {
        if inferred {
            self.store.set_setting("addr_inferred", "true")?;
        }
        for (name, addr) in [
            ("public_node_addr", node_addr),
            ("public_proxy_addr", proxy_addr),
        ] {
            if let Some(addr) = addr {
                self.store.set_setting(name, addr)?;
            }
        }
        Ok(())
    }
}

/// The address others use for `port`: the one that was `given`, else at the public
/// address.
fn public_addr(given: &Option<String>, ip: Option<IpAddr>, port: u16) -> Option<String> {
    let found = || ip.map(|ip| SocketAddr::new(ip, port).to_string());
    given.clone().or_else(found)
}

pub async fn run_with_listeners(
    node_listener: TcpListener,
    proxy_listener: TcpListener,
    cfg: HubConfig,
) -> Result<()> {
    let (_, public_ip) = watch::channel(PublicIp::Unknown);
    let (_, announced) = oneshot::channel();
    serve(node_listener, proxy_listener, cfg, public_ip, announced).await
}

/// `announced` when the banner is printed and what it says is kept.
async fn serve(
    node_listener: TcpListener,
    proxy_listener: TcpListener,
    cfg: HubConfig,
    public_ip: watch::Receiver<PublicIp>,
    announced: oneshot::Receiver<()>,
) -> Result<()> {
    // Derive actual bound ports from the listeners
    let node_port = node_listener.local_addr()?.port();
    let proxy_bind_addr = proxy_listener.local_addr()?;
    let proxy_port = proxy_bind_addr.port();

    let HubConfig {
        store,
        tls,
        admin,
        public_node_addr,
        public_proxy_addr,
        public_dashboard_url,
        fingerprint,
        udp_relay,
        probe_results,
        probe,
        geo_lookup,
        probe_target,
    } = cfg;
    // A dashboard on localhost is no use in a link opened from another machine.
    let dashboard_port = admin
        .as_ref()
        .and_then(|(listen, _)| listen.parse::<SocketAddr>().ok())
        .filter(|addr| !addr.ip().is_loopback() && addr.port() != 0)
        .map(|addr| addr.port());
    let hub = Arc::new(Hub {
        store,
        tls,
        public_node_addr,
        public_proxy_addr,
        public_ip,
        dashboard: (public_dashboard_url, dashboard_port),
        fingerprint,
        node_port,
        proxy_port,
        proxy_bind_addr,
        udp_relay: udp_relay.map(Arc::new),
        udp_assoc: Mutex::new(HashMap::new()),
        nodes: Mutex::default(),
        upstreams: Mutex::new(HashMap::new()),
        probe: probe.unwrap_or_else(|| {
            let target = probe_target.clone();
            Arc::new(move |spec| {
                let target = target.clone();
                Box::pin(probe_upstream(spec, target))
            })
        }),
        probe_target,
        geo_lookup: geo_lookup.unwrap_or_else(|| geo::lookup(|| TcpStream::connect(geo::SERVICE))),
        geo_cache: Mutex::new(HashMap::new()),
        probe_slots: Arc::new(tokio::sync::Semaphore::new(8)),
        bg_probe_gate: Mutex::new(()),
        pending: Mutex::new(HashMap::new()),
        rr: AtomicUsize::new(0),
        conn_seq: AtomicU64::new(1),
        sessions: Mutex::new(HashMap::new()),
        node_bytes: Mutex::new(HashMap::new()),
        user_bytes: Mutex::new(HashMap::new()),
        node_stats: Mutex::new(HashMap::new()),
        node_conns: StdMutex::new(HashMap::new()),
        last_auth: StdMutex::new(HashMap::new()),
        joins: joins::Joins::new(),
    });
    hub.reload_upstreams().await?;
    let mut saved = hub.recall_checks().await.unwrap_or_else(|error| {
        tracing::warn!(%error, "could not read which proxies worked");
        HashMap::new()
    });
    let save_hub = hub.clone();
    tokio::spawn(async move {
        let mut turn = 0;
        loop {
            tokio::time::sleep(SAVE_CHECKS_EVERY).await;
            turn = (turn + 1) % SAVE_CHANGES_EVERY;
            if let Err(error) = save_hub.save_checks(&mut saved, turn == 0).await {
                tracing::warn!(%error, "could not note which proxies work");
            }
        }
    });
    let checks = probe_results.is_none();
    if checks {
        let probe_hub = hub.clone();
        tokio::spawn(async move {
            probe_hub.probe_due().await;
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            interval.tick().await;
            loop {
                interval.tick().await;
                probe_hub.probe_due().await;
            }
        });
    }
    if let Some(mut results) = probe_results {
        let probe_hub = hub.clone();
        tokio::spawn(async move {
            while let Some((id, result)) = results.recv().await {
                probe_hub.record_probe(id, result).await;
            }
        });
    }
    tokio::spawn(hub.clone().follow_database(checks));

    // Central UDP demux: one socket, datagrams routed to an association by the
    // client's source IP (set when the association is created).
    if let Some(relay) = hub.udp_relay.clone() {
        let h = hub.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, src) = match relay.recv_from(&mut buf).await {
                    Ok(v) => v,
                    // UDP recv errors are typically per-datagram (e.g. an ICMP
                    // port-unreachable surfaced on the next recv). Keep serving;
                    // never kill the relay for every association on one error.
                    Err(_) => continue,
                };
                // Look up by client IP, then drop the map lock before parsing or
                // copying so one association cannot stall the others.
                let assoc = {
                    let m = h.udp_assoc.lock().await;
                    m.get(&src.ip())
                        .map(|a| (a.to_node.clone(), a.client_src.clone(), a.meter.clone()))
                };
                let Some((to_node, client_src, meter)) = assoc else {
                    continue;
                };
                // Lock the association to the first client socket we hear from and
                // ignore datagrams from any other source (anti-injection: an
                // off-path spoof of the client IP cannot hijack the reply path).
                {
                    let mut cs = client_src.lock().unwrap();
                    match *cs {
                        None => *cs = Some(src),
                        Some(known) if known != src => continue,
                        _ => {}
                    }
                }
                // Mark activity (idle timer) and enforce the per-second rate cap.
                if !meter.lock().unwrap().allow(Instant::now()) {
                    continue;
                }
                if let Some((host, port, off)) = socks5::parse_udp_header(&buf[..n]) {
                    // Bounded queue: drop on overflow rather than grow hub memory.
                    let _ = to_node.try_send(UdpDatagram {
                        host,
                        port,
                        data: buf[off..n].to_vec(),
                    });
                }
            }
        });
    }

    let listen = [&node_listener, &proxy_listener].map(|socket| socket.local_addr().ok());
    let (auth, tls, admin_on) = (
        hub.store.auth_required().unwrap_or(false),
        hub.tls.is_some(),
        admin.is_some(),
    );
    tokio::spawn(async move {
        // The installer waits for this line, and then shows what the banner said.
        let _ = announced.await;
        tracing::info!(
            node_listen = ?listen[0],
            proxy_listen = ?listen[1],
            auth,
            tls,
            admin = admin_on,
            "warren hub up"
        );
    });

    if let Some((listen, token)) = admin {
        let h = hub.clone();
        tokio::spawn(async move {
            if let Err(e) = run_admin(listen, h, token).await {
                tracing::error!(error = %e, "admin server stopped");
            }
        });
    }

    let h1 = hub.clone();
    let node_task = tokio::spawn(async move {
        loop {
            match node_listener.accept().await {
                Ok((stream, peer)) => {
                    prepare_link(&stream);
                    let h = h1.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_node_conn(stream, peer.ip(), h).await {
                            tracing::debug!(%peer, error = %e, "node conn ended");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "node accept failed");
                    // EMFILE/ENFILE fail instantly; without a pause this loop
                    // hot-spins at 100% CPU exactly when the process is fd-starved.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    let h2 = hub.clone();
    let proxy_task = tokio::spawn(async move {
        let mut warned = None::<Instant>;
        loop {
            match proxy_listener.accept().await {
                // Hanging up is an answer; a client that isn't let in waits for one.
                // Devices and the dashboard need what is left.
                Ok((stream, _)) if files::few_left(&stream) => {
                    if warned.is_none_or(|at| at.elapsed() > Duration::from_secs(60)) {
                        warned = Some(Instant::now());
                        tracing::warn!("too many files open: turning proxy clients away");
                    }
                }
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true); // proxied splice: no Nagle stalls
                    let h = h2.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_client(stream, h).await {
                            tracing::debug!(%peer, error = %e, "client conn ended");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "client accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    tokio::try_join!(node_task, proxy_task)?;
    Ok(())
}

/// Max concurrent node links from a single source IP. A node holds exactly one
/// link, so anything beyond a small reconnect overlap is abuse.
const MAX_NODE_CONNS_PER_IP: u32 = 16;

/// RAII per-IP node-connection counter. Increments on acquire, decrements (and
/// prunes the map entry) on drop, so the count tracks live links exactly.
struct NodeConnGuard {
    hub: Arc<Hub>,
    ip: IpAddr,
}

impl NodeConnGuard {
    fn acquire(hub: &Arc<Hub>, ip: IpAddr) -> Option<Self> {
        let mut m = hub.node_conns.lock().unwrap();
        let c = m.entry(ip).or_insert(0);
        if *c >= MAX_NODE_CONNS_PER_IP {
            return None;
        }
        *c += 1;
        Some(Self {
            hub: hub.clone(),
            ip,
        })
    }
}

impl Drop for NodeConnGuard {
    fn drop(&mut self) {
        let mut m = self.hub.node_conns.lock().unwrap();
        if let Some(c) = m.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

async fn handle_node_conn(stream: TcpStream, peer_ip: IpAddr, hub: Arc<Hub>) -> Result<()> {
    let Some(_conn_guard) = NodeConnGuard::acquire(&hub, peer_ip) else {
        tracing::debug!(%peer_ip, "too many node connections from this IP; dropping");
        return Ok(());
    };
    // Bounded: a peer that connects and never sends a ClientHello must not pin
    // this task, the fd, and a per-IP conn slot forever.
    let conn = match &hub.tls {
        Some(acceptor) => Conn::ServerTls(
            timeout(ENROLL_TIMEOUT, acceptor.accept(stream))
                .await
                .map_err(|_| anyhow::anyhow!("tls handshake timed out"))??,
        ),
        None => Conn::Plain(stream),
    };
    // The node<->hub link is one yamux connection. The hub only accepts streams;
    // the first is the control channel, each later one is a data stream for a
    // pending dial. The driver continuously polls the connection (yamux only
    // makes progress while polled) and forwards inbound streams over the channel,
    // so the connection stays live even while we read Hello / splice. Its handle
    // aborts the driver on drop, so every return below tears the link down.
    let (mut stream_rx, _driver) = mux::server(conn);

    // Enroll on the first inbound stream (the control channel), bounded so a
    // peer that finishes TLS then stalls cannot pin the driver task + socket.
    // Any early exit (timeout, decode error, reject, wrong first stream) drops
    // the driver handle and tears down; only a Welcome falls through.
    let enrolled = timeout(ENROLL_TIMEOUT, async {
        let mut ctrl = match stream_rx.recv().await {
            Some(s) => s,
            None => return Ok(None),
        };
        let hello = match read_msg::<_, Greeting>(&mut ctrl).await? {
            Greeting::Control(h) => h,
            Greeting::Data(_) | Greeting::Client(_) => {
                tracing::warn!("node's first stream was not control; dropping connection");
                return Ok(None);
            }
        };
        // On reject/pending the reply is already written inside enroll_node.
        match enroll_node(&hello, &mut ctrl, &hub).await? {
            Some(id) => Ok::<_, anyhow::Error>(Some((ctrl, hello, id))),
            None => {
                // The reply is only queued so far, and returning cuts the link.
                // Wait for the device to read it and hang up, or it would only
                // see a dropped connection and never learn why.
                let _ = timeout(Duration::from_secs(3), ctrl.read_u8()).await;
                Ok(None)
            }
        }
    })
    .await;
    let (ctrl, hello, node_id) = match enrolled {
        Ok(Ok(Some(v))) => v,
        // timeout, decode error, reject/pending, or non-control first stream:
        // dropping _driver aborts the connection.
        _ => return Ok(()),
    };
    let pubkey = identity::fingerprint(&hello.pubkey);
    // Fired by a key revocation to force this link down (see Hub::disconnect_node).
    let shutdown = Arc::new(Notify::new());

    let (tx, mut rx) = mpsc::unbounded_channel::<HubToNode>();
    let info = Arc::new(StdMutex::new(NodeReport::default()));
    // The node dialed out from its residential connection, so the control-conn
    // source IP IS its public egress IP (same NAT as proxied traffic). Set it
    // directly: reliable and instant, no dependency on the node reaching an
    // external IP-echo service (the old node-side ip-api self-report failed on
    // networks that block its plaintext call). Geo is resolved hub-side below.
    info.lock().unwrap().ip = Some(peer_ip.to_string());
    // The device's group is the name of the token it joined with. Older nodes
    // send it on every connect, newer ones only until they are accepted.
    if let Some(token) = &hello.token {
        if hub.store.token_valid(token).unwrap_or(false) {
            let _ = hub.store.set_node_token(&pubkey, token);
        }
    }
    let group = hub.store.node_group(&pubkey).ok().flatten();
    let addr = hub.store.node_addr(&pubkey).unwrap_or_else(|error| {
        tracing::warn!(%error, "could not assign a device address");
        None
    });
    // Newer devices say so themselves in a moment (`Prefs`).
    let share = Arc::new(AtomicBool::new(hello.protocol_version < CLIENT_MIN_VERSION));
    let caller = Arc::new(mesh::Caller::new(
        pubkey.clone(),
        node_id.clone(),
        hello.node_name.clone(),
    ));
    // Unique per-connection sequence so a reconnect (same id) and the dead-peer
    // reap of its stale predecessor cannot evict each other.
    let conn_seq = hub.next_conn_id();
    hub.add_node(NodeEntry {
        id: node_id.clone(),
        name: hello.node_name.clone(),
        since: unix_now(),
        tx: tx.clone(),
        fails: Arc::new(AtomicU32::new(0)),
        last_fail: Arc::new(AtomicI64::new(0)),
        host_fails: Arc::new(StdMutex::new(HashMap::new())),
        load: Load::default(),
        protocol_version: hello.protocol_version,
        agent_version: hello.agent_version.clone(),
        info: info.clone(),
        group,
        addr,
        share: share.clone(),
        conn_seq,
        pubkey,
        shutdown: shutdown.clone(),
    })
    .await;
    tracing::info!(node = %node_id.0, ip = %peer_ip, ver = hello.protocol_version, "node enrolled");

    // Tell new-enough nodes our version so they can self-update. Gated: a node
    // older than the version that introduced HubVersion would fail to decode it.
    if hello.protocol_version >= HUB_VERSION_MIN {
        let _ = tx.send(HubToNode::HubVersion {
            version: env!("CARGO_PKG_VERSION").to_string(),
        });
    }

    // Geo-locate the node's IP from the hub (which has reliable connectivity),
    // rather than relying on the node to do it. Best-effort.
    let geo_info = info.clone();
    let geo_hub = hub.clone();
    let locating = tokio::spawn(async move {
        let (country, city) = geo_hub.place(&peer_ip.to_string()).await;
        let mut r = geo_info.lock().unwrap();
        r.country = country;
        r.city = city;
    });

    let (mut rd, mut wr) = split(ctrl);

    let ping_tx = tx.clone();
    let pinger = tokio::spawn(async move {
        let mut n = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            n += 1;
            if ping_tx.send(HubToNode::Ping { nonce: n }).is_err() {
                break;
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_msg(&mut wr, &msg).await.is_err() {
                break;
            }
        }
    });

    // Control receive loop runs as its own task: read_msg is not cancel-safe, so
    // it cannot share a tokio::select with the data-accept loop below. A dead peer
    // (no traffic for NODE_READ_TIMEOUT, ~3 missed pings) ends it and tears down.
    let ctrl_info = info.clone();
    let ctrl_hub = hub.clone();
    let ctrl_tx = tx.clone();
    // Returns WHY it ended so the disconnect can be logged with a reason: a
    // dead-peer timeout (no NodeToHub traffic for LINK_READ_TIMEOUT, ~3 missed
    // pings) or a control read/decode error.
    let mut ctrl_loop = tokio::spawn(async move {
        loop {
            match timeout(mux::LINK_READ_TIMEOUT, read_msg::<_, NodeToHub>(&mut rd)).await {
                Ok(Ok(msg)) => match msg {
                    NodeToHub::Pong { .. } => {}
                    NodeToHub::DialFailed { conn_id, reason } => {
                        tracing::debug!(conn_id, %reason, "node reported dial failed");
                        ctrl_hub.dial_failed(&ctrl_tx, conn_id, reason).await;
                    }
                    NodeToHub::Info { .. } => {
                        // Ignored: ip/country/city are hub-authoritative. The hub
                        // sets `ip` from the control-conn peer address (the node's
                        // real egress) and resolves geo itself. Trusting the
                        // node-reported values here would let a malicious node spoof
                        // its country and capture `user-region-*` traffic it should
                        // not serve.
                    }
                    NodeToHub::Latency { ms } => {
                        ctrl_info.lock().unwrap().latency_ms = Some(ms);
                    }
                    NodeToHub::Prefs { share: wanted } => {
                        share.store(wanted, Ordering::Relaxed);
                    }
                },
                Ok(Err(_)) => return "control connection lost",
                Err(_) => return "stopped responding (~75s, no pong)",
            }
        }
    });

    // Data-accept loop: each later inbound stream is a data connection for a
    // pending dial. Streams arrive from the driver via the channel; recv returns
    // None when the driver stops (connection closed).
    let accept_hub = hub.clone();
    let accept = async {
        while let Some(stream) = stream_rx.recv().await {
            let h = accept_hub.clone();
            let caller = caller.clone();
            tokio::spawn(async move {
                if let Err(error) = handle_data_stream(stream, &caller, h).await {
                    tracing::debug!(%error, "stream ended");
                }
            });
        }
    };

    // Whichever ends first (connection died, or control loop hit error/timeout)
    // tears the node down. The reason is logged so it shows in the hub log.
    let reason = tokio::select! {
        _ = accept => "connection closed",
        r = &mut ctrl_loop => r.unwrap_or("control task ended"),
        _ = shutdown.notified() => "key revoked",
    };

    hub.remove_node(&node_id, conn_seq).await;
    locating.abort();
    pinger.abort();
    writer.abort();
    ctrl_loop.abort();
    // _driver's DriverHandle aborts the yamux driver when it drops here.
    tracing::info!(node = %node_id.0, reason, "node disconnected");
    Ok(())
}

/// A stream's first frame says which pending dial it serves, or what the device
/// wants for itself. The read is bounded so a stream opened but never identified
/// cannot leak this task.
async fn handle_data_stream(mut s: MuxStream, caller: &mesh::Caller, hub: Arc<Hub>) -> Result<()> {
    match timeout(DATA_HELLO_TIMEOUT, read_msg::<_, Greeting>(&mut s)).await?? {
        Greeting::Data(dh) => handle_data(dh, s, hub).await,
        Greeting::Client(req) => mesh::serve(req, s, caller, &hub).await,
        // A second control stream is unexpected; ignore it.
        Greeting::Control(_) => Ok(()),
    }
}

/// Validate a node's Hello on the control stream and reply. Returns the node's
/// id on success (Welcome sent); None if rejected or left pending (reply sent).
async fn enroll_node(
    hello: &Hello,
    conn: &mut MuxStream,
    hub: &Arc<Hub>,
) -> Result<Option<NodeId>> {
    // 0. Accept a RANGE of node versions [MIN..=CURRENT] so an additive bump does
    //    not force every node to reinstall at once. Newer hub messages are gated
    //    per node by the version recorded below. Only reject genuinely
    //    incompatible nodes (older than the shared-framing floor, or from the
    //    future), with a clear reason instead of a confusing decode failure.
    let nv = hello.protocol_version;
    if !(warren_proto::MIN_PROTOCOL_VERSION..=warren_proto::PROTOCOL_VERSION).contains(&nv) {
        let _ = write_msg(
            conn,
            &HelloReply::Reject {
                reason: format!(
                    "protocol version unsupported: hub speaks {} (min {}), node speaks {}; update the node",
                    warren_proto::PROTOCOL_VERSION,
                    warren_proto::MIN_PROTOCOL_VERSION,
                    nv
                ),
            },
        )
        .await;
        return Ok(None);
    }

    // 1. The node must own its key and present a fresh timestamp.
    if !identity::verify_auth(&hello.pubkey, hello.timestamp, &hello.signature) {
        let _ = write_msg(
            conn,
            &HelloReply::Reject {
                reason: "bad signature".into(),
            },
        )
        .await;
        return Ok(None);
    }
    // i128: a crafted timestamp near u64::MAX would overflow i64 subtraction
    // (debug panic). Wide math keeps the comparison exact for any input.
    let skew = (unix_now() as i128 - hello.timestamp as i128).abs();
    if skew > 120 {
        let _ = write_msg(
            conn,
            &HelloReply::Reject {
                reason: "stale timestamp".into(),
            },
        )
        .await;
        return Ok(None);
    }

    let pk_hex = identity::fingerprint(&hello.pubkey);

    // 1a. Replay guard: each new Hello must carry a strictly newer timestamp than
    //     the last one accepted for this key. A captured Hello (same timestamp)
    //     is therefore rejected, so it cannot be replayed inside the 120s skew
    //     window to displace the live link. (Lock released before the await.)
    let replayed = {
        let mut seen = hub.last_auth.lock().unwrap();
        // An entry whose timestamp fell out of the 120s skew window can no
        // longer be replayed (the skew check above already rejects anything
        // that old), so it is dead weight. Pruning bounds the map: anyone can
        // mint fresh keypairs with valid self-signatures, so without this the
        // map would grow forever.
        if seen.len() >= 1024 {
            let cutoff = (unix_now() - 121).max(0) as u64;
            seen.retain(|_, ts| *ts >= cutoff);
        }
        match seen.get(&pk_hex) {
            Some(&prev) if hello.timestamp <= prev => true,
            _ => {
                seen.insert(pk_hex.clone(), hello.timestamp);
                false
            }
        }
    };
    if replayed {
        let _ = write_msg(
            conn,
            &HelloReply::Reject {
                reason: "stale or replayed timestamp".into(),
            },
        )
        .await;
        return Ok(None);
    }

    // Names end up in logs and in the terminal of whoever approves the device.
    if hello.node_name.chars().any(char::is_control) {
        let _ = write_msg(
            conn,
            &HelloReply::Reject {
                reason: "this device's name has characters in it that can't be shown".into(),
            },
        )
        .await;
        return Ok(None);
    }

    // 1b. Enrollment: an already-approved key, or a valid token (auto-approve),
    //    otherwise record as pending and ask for admin approval.
    let code = identity::short_code(&hello.pubkey);
    let token = hello
        .token
        .as_deref()
        .filter(|t| hub.store.token_valid(t).unwrap_or(false));
    let approved = hub.store.is_node_approved(&pk_hex).unwrap_or(false);

    // 2. Names disambiguate routing (`user+name`), so a device may not claim a
    //    name already approved for a DIFFERENT key (its own key is excluded, so
    //    reconnects are fine). A store error rejects (fail closed) rather than
    //    letting a duplicate name through.
    let mut taken = false;
    let mut joined = false;
    if let (false, Some(with)) = (approved, token) {
        // Checked and written in one go: closes the race where two nodes with the
        // same name enroll concurrently, both find it free, both get approved, and
        // then permanently reject each other on reconnect.
        let device = Joining {
            pubkey: pk_hex.clone(),
            name: hello.node_name.clone(),
            token: with.to_string(),
        };
        match hub.joins.join(&hub.store, device).await {
            Some(Joined::Yes) => joined = true,
            Some(Joined::NameTaken) | None => taken = true,
            // It has to ask, like one without a code.
            Some(Joined::CodeGone) => {}
        }
    }
    if !joined && !taken {
        taken = hub
            .store
            .node_name_taken_by_other(&hello.node_name, &pk_hex)
            .unwrap_or(true);
    }
    if taken {
        let _ = write_msg(
            conn,
            &HelloReply::Reject {
                reason: format!(
                    "node name '{}' is already in use by another device; pass a unique --name",
                    hello.node_name
                ),
            },
        )
        .await;
        return Ok(None);
    }
    if joined {
        tracing::info!(%code, name = %hello.node_name, "node approved via token");
    } else if approved {
        // The name was free a moment ago (2), so a refusal is a lost race; the
        // stale name only matters until the next reconnect.
        let _ = hub.store.rename_node(&pk_hex, &hello.node_name);
        if let Some(token) = token {
            let _ = hub.store.grant_access_if_undecided(&pk_hex, token);
        }
    } else {
        let waiting = hub
            .store
            .list_pending()
            .is_ok_and(|rows| rows.iter().any(|(pk, ..)| *pk == pk_hex));
        let _ = hub.store.add_pending(&pk_hex, &hello.node_name, &code);
        let reply = if nv >= CLIENT_MIN_VERSION {
            let (url, port) = hub.dashboard.clone();
            HelloReply::PendingAt { url, port }
        } else {
            HelloReply::Pending { code: code.clone() }
        };
        let _ = write_msg(conn, &reply).await;
        // A waiting device asks again every few seconds; log it once.
        if !waiting {
            let code = identity::approve_code(&hello.pubkey, hub.fingerprint.as_deref());
            tracing::info!(%code, name = %hello.node_name, "device is waiting for approval");
        }
        return Ok(None);
    }

    let node_id = NodeId(format!("{}-{}", hello.node_name, code));
    write_msg(
        conn,
        &HelloReply::Welcome {
            node_id: node_id.clone(),
        },
    )
    .await?;
    Ok(Some(node_id))
}

async fn handle_data(dh: DataHello, conn: MuxStream, hub: Arc<Hub>) -> Result<()> {
    let mut pending = hub.pending.lock().await;
    match pending.entry(dh.conn_id) {
        Entry::Occupied(ask) if ask.get().nonce == dh.nonce => {
            let _ = ask.remove().answer.send(Ok(conn));
        }
        // Right conn_id, wrong nonce: not the node we dialed, whose data stream
        // can still arrive.
        Entry::Occupied(_) => {
            tracing::warn!(conn_id = dh.conn_id, "data stream nonce mismatch; dropped");
        }
        Entry::Vacant(_) => tracing::debug!(conn_id = dh.conn_id, "data conn with no pending dial"),
    }
    Ok(())
}

fn host_fail_count(m: &StdMutex<HashMap<String, u32>>, host: &str) -> u32 {
    m.lock().unwrap().get(host).copied().unwrap_or(0)
}

/// Routing rank for a node on a given host; lower sorts first. Order: nodes
/// healthy globally before unhealthy, then healthy-on-this-host before not, then
/// least in-flight, then fewest host failures, then fewest global failures. So a
/// recovered/healthy idle node is preferred and an unhealthy one is tried only as
/// a last resort. Pure (the booleans gate the tiers) so the ordering is testable.
fn route_rank(eff_fails: u32, host_fails: u32, load: (bool, u32)) -> pool::Rank {
    (
        eff_fails >= UNHEALTHY_AT,
        host_fails >= UNHEALTHY_AT,
        load,
        host_fails,
        eff_fails,
    )
}

/// How the client wants its request routed, parsed from the proxy username.
#[derive(Debug, PartialEq, Clone, Default)]
enum Route {
    /// `user`: any healthy device (round-robin + failover).
    #[default]
    Pool,
    /// `user+name`: pin one named device (no fallback if offline).
    Device(String),
    /// `user-session-KEY`: stick to one device for this session key.
    Session(String),
    /// `user-region-COUNTRY`: route through a device whose reported geo country is
    /// that one, by its name or code. No fallback to other regions if none match.
    Region(String),
    /// `user-group-NAME`: route through any node that joined with the enroll token
    /// named NAME (case-insensitive). No fallback if none match.
    Group(String),
    /// Restrict routing to one exit kind.
    ExitType(bool),
}

/// Parse `(base_user, route)` from a proxy username. `-session-`, `-region-`, and
/// `-group-` are checked first (all rejected at user creation, so they cannot
/// collide), then `+`.
fn parse_route(user: &str) -> (&str, Route) {
    if let Some((base, key)) = user.split_once("-session-") {
        if !key.is_empty() {
            return (base, Route::Session(key.to_string()));
        }
    }
    if let Some((base, region)) = user.split_once("-region-") {
        if !region.is_empty() {
            return (base, Route::Region(region.to_string()));
        }
    }
    if let Some((base, group)) = user.split_once("-group-") {
        if !group.is_empty() {
            return (base, Route::Group(group.to_string()));
        }
    }
    if let Some((base, kind)) = user.split_once("-type-") {
        match kind {
            "device" => return (base, Route::ExitType(false)),
            "external" => return (base, Route::ExitType(true)),
            _ => {}
        }
    }
    match user.split_once('+') {
        Some((base, name)) if !name.is_empty() => (base, Route::Device(name.to_string())),
        _ => (user, Route::Pool),
    }
}

/// What the client spoke, and (for plain HTTP) the rewritten request to send
/// to the target once a data connection is open.
enum Mode {
    Connect,
    Socks5,
    Http(Vec<u8>),
}

async fn handle_client(mut client: TcpStream, hub: Arc<Hub>) -> Result<()> {
    // Detect the client protocol by peeking the first byte (0x05 = SOCKS5).
    let mut peek = [0u8; 1];
    let peeked = match timeout(PROXY_HANDSHAKE_TIMEOUT, client.peek(&mut peek)).await {
        Ok(r) => r?,
        Err(_) => return Ok(()), // connected but sent nothing in time
    };
    if peeked == 0 {
        tracing::debug!(peer = ?client.peer_addr().ok(), "client closed before sending any bytes");
        return Ok(());
    }

    // Fail CLOSED: a store error (locked db, I/O) must require auth, not
    // silently turn the pool into an open relay for this connection.
    let need_auth = hub.store.auth_required().unwrap_or(true);
    let store = hub.store.clone();
    // The proxy username encodes how to route (user / user+device / user-session-K).
    // Auth runs inside the SOCKS5/HTTP paths, so capture the route there and read
    // it back once the target is known. The password is checked against the base.
    let route_cell: Arc<StdMutex<Route>> = Arc::new(StdMutex::new(Route::Pool));
    let route_cap = route_cell.clone();
    let user_cell: Arc<StdMutex<String>> = Arc::new(StdMutex::new(String::new()));
    let user_cap = user_cell.clone();
    let verify = move |u: &str, p: &str| {
        let (base, route) = parse_route(u);
        *route_cap.lock().unwrap() = route;
        *user_cap.lock().unwrap() = base.to_string();
        store.check_user(base, p).unwrap_or(false)
    };
    let route_optional = route_cell.clone();
    let user_optional = user_cell.clone();
    let optional_verify = move |u: &str, _p: &str| {
        let (base, route) = parse_route(u);
        *route_optional.lock().unwrap() = route;
        *user_optional.lock().unwrap() = base.to_string();
        true
    };

    let (mode, host, port) = if peek[0] == 0x05 {
        let negotiation = async {
            if need_auth {
                socks5::negotiate(&mut client, Some(&verify)).await
            } else {
                socks5::negotiate_optional(&mut client, &optional_verify).await
            }
        };
        let neg = match timeout(PROXY_HANDSHAKE_TIMEOUT, negotiation).await {
            Ok(r) => r?,
            Err(_) => return Ok(()),
        };
        match neg {
            Some(socks5::Socks5Req::Connect { host, port }) => (Mode::Socks5, host, port),
            Some(socks5::Socks5Req::UdpAssociate) => {
                // UDP relay: a different shape from the TCP splice, so it gets its
                // own handler. Route/user were captured by the auth closure above.
                let route = std::mem::take(&mut *route_cell.lock().unwrap());
                let base_user = std::mem::take(&mut *user_cell.lock().unwrap());
                return handle_udp_associate(client, hub, route, base_user).await;
            }
            None => return Ok(()), // rejected, reply already sent
        }
    } else {
        let req = match timeout(PROXY_HANDSHAKE_TIMEOUT, proxy::read_request(&mut client)).await {
            Ok(r) => r?,
            Err(_) => return Ok(()),
        };
        if let Some((username, password)) = req.authorization().and_then(proxy::parse_basic) {
            if need_auth {
                if !verify(&username, &password) {
                    proxy::write_auth_required(&mut client).await?;
                    return Ok(());
                }
            } else {
                let (base, route) = parse_route(&username);
                *route_cell.lock().unwrap() = route;
                *user_cell.lock().unwrap() = base.to_string();
            }
        } else if need_auth {
            proxy::write_auth_required(&mut client).await?;
            return Ok(());
        }
        if req.method.eq_ignore_ascii_case("CONNECT") {
            // host:port, bracketed IPv6, or bare host (defaults to port 443).
            match proxy::split_connect_target(&req.target) {
                Some((h, port)) => (Mode::Connect, h, port),
                None => {
                    proxy::write_bad_gateway(&mut client).await?;
                    return Ok(());
                }
            }
        } else {
            // plain HTTP: absolute-URI request, forwarded in origin form.
            match proxy::forward_request(&req) {
                Some((h, p, head)) => (Mode::Http(head), h, p),
                None => {
                    proxy::write_bad_gateway(&mut client).await?;
                    return Ok(());
                }
            }
        }
    };

    let route = std::mem::take(&mut *route_cell.lock().unwrap());
    let base_user = std::mem::take(&mut *user_cell.lock().unwrap());
    // Resolve both exit kinds together, then apply selector-specific eligibility.
    // An unauthenticated client (`!need_auth`) must never reach external proxies
    // even if a proxy user was added mid-handshake; likewise re-check the store
    // so a concurrent user deletion cannot open a relay.
    let allow_upstreams = need_auth && hub.store.auth_required().unwrap_or(false);
    // `NAME.warren` reaches that device itself, whatever the username says. Like
    // external proxies, only for clients that logged in.
    let device = peers::device_ref(&host).filter(|_| allow_upstreams);
    let (from, session_key, host) = match device {
        Some(device) => match mesh::find_device(&hub, &device).await {
            Ok(device) => (pool::Through::This(device), None, SELF_HOST.to_string()),
            Err(_) => return Ok(reject(&mut client, &mode).await?),
        },
        None => {
            let (wanted, key) = hub.wanted(route, allow_upstreams).await;
            (pool::Through::Best(wanted), key, host)
        }
    };
    let Ok(mut connected) = hub.connect_via(from, &host, port, For::Client).await else {
        reject(&mut client, &mode).await?;
        return Ok(());
    };
    if let Some(key) = &session_key {
        hub.set_session(key, &connected.exit.name).await;
    }
    let stream = &mut connected.stream;
    match &mode {
        Mode::Connect => proxy::write_established(&mut client).await?,
        Mode::Socks5 => socks5::write_reply(&mut client, socks5::REP_SUCCESS).await?,
        Mode::Http(head) => stream.write_all(head).await?,
    }
    if let Ok((a, b)) = splice::ask(&mut client, stream).await {
        hub.add_exit_bytes(&connected.exit, &base_user, a + b).await;
    }
    Ok(())
}

async fn reject(client: &mut TcpStream, mode: &Mode) -> std::io::Result<()> {
    match mode {
        Mode::Connect | Mode::Http(_) => proxy::write_bad_gateway(client).await,
        Mode::Socks5 => socks5::write_reply(client, socks5::REP_GENERAL_FAILURE).await,
    }
}

/// SOCKS5 UDP ASSOCIATE: pick a node, open a UDP relay stream to it, register the
/// association (keyed by client IP), and bridge client datagrams to/from the
/// node's residential UDP egress. The association lives until the client's TCP
/// control connection closes. Datagrams ride the shared relay socket; the central
/// demux task routes inbound ones here by client IP.
async fn handle_udp_associate(
    mut client: TcpStream,
    hub: Arc<Hub>,
    route: Route,
    base_user: String,
) -> Result<()> {
    let _ = &base_user; // UDP byte metering not tracked per-user yet.
    let upstream_pin = match &route {
        Route::Device(name) => hub.upstream_name_exists(name).await,
        Route::Session(key) => match hub.session_node(key).await {
            Some(name) => hub.upstream_name_exists(&name).await,
            None => false,
        },
        _ => false,
    };
    if upstream_pin {
        socks5::write_reply(&mut client, socks5::REP_CMD_NOT_SUPPORTED).await?;
        return Ok(());
    }
    let Some(relay) = hub.udp_relay.clone() else {
        socks5::write_reply(&mut client, socks5::REP_GENERAL_FAILURE).await?;
        return Ok(());
    };

    // Candidate devices for this route; open_udp picks among those that can carry
    // UDP, so an older node in the pool is skipped here but still serves TCP.
    // Sticky sessions over UDP pin to the device that served the session, same as
    // TCP, falling back to the full pool if that device is gone. Without this,
    // `user-session-KEY` would silently spread datagrams across the pool.
    let (mut wanted, session_key) = hub.wanted(route, true).await;
    if session_key.is_some() {
        let external = |exits: Vec<Live>| exits.iter().any(|e| matches!(e, Live::External(_)));
        if hub.live(&wanted, external).await {
            socks5::write_reply(&mut client, socks5::REP_CMD_NOT_SUPPORTED).await?;
            return Ok(());
        }
    }
    wanted.external = false;
    let from = pool::Through::Best(wanted);
    let opened = match hub.open_udp(from, For::Client).await {
        Ok(opened) => opened,
        Err(reason) => {
            tracing::debug!(%reason, "udp associate failed");
            socks5::write_reply(&mut client, socks5::REP_GENERAL_FAILURE).await?;
            return Ok(());
        }
    };
    // Stick the session to the chosen device so later requests (TCP or UDP) on the
    // same session key land on it too.
    if let Some(key) = &session_key {
        hub.set_session(key, &opened.exit.name).await;
    }
    let Connected {
        stream,
        exit,
        _slot,
    } = opened;
    let conn_id = hub.next_conn_id();
    tracing::debug!(node = %exit.name, "udp associate");

    // Tell the client where to send datagrams BEFORE registering the association,
    // so a failed reply write cannot leak a map entry (the client only sends
    // datagrams after this reply, a full round trip away).
    let client_ip = client.peer_addr()?.ip();
    address::known(&hub.public_ip).await;
    let bnd = udp_bnd_addr(&hub, &relay, &client);
    socks5::write_reply_addr(&mut client, socks5::REP_SUCCESS, bnd).await?;

    let (to_node, mut node_rx) = mpsc::channel::<UdpDatagram>(UDP_QUEUE_DEPTH);
    let client_src = Arc::new(StdMutex::new(None::<SocketAddr>));
    let meter = Arc::new(StdMutex::new(AssocMeter::new(Instant::now())));
    hub.udp_assoc.lock().await.insert(
        client_ip,
        UdpAssoc {
            id: conn_id,
            to_node,
            client_src: client_src.clone(),
            meter: meter.clone(),
        },
    );

    let (mut srd, mut swr) = split(stream);

    // client -> node: drain the channel (fed by the central demux) to the stream.
    let writer = tokio::spawn(async move {
        while let Some(dg) = node_rx.recv().await {
            if write_msg(&mut swr, &dg).await.is_err() {
                break;
            }
        }
    });

    // node -> client: read replies, wrap in the SOCKS5 UDP header, send via the
    // relay to the client's learned source address.
    let relay_tx = relay.clone();
    let csrc = client_src.clone();
    let mut reader = tokio::spawn(async move {
        while let Ok(dg) = read_msg::<_, UdpDatagram>(&mut srd).await {
            let dest = *csrc.lock().unwrap();
            if let Some(ca) = dest {
                if let Some(pkt) = socks5::wrap_udp(&dg.host, dg.port, &dg.data) {
                    let _ = relay_tx.send_to(&pkt, ca).await;
                }
            }
        }
    });

    // The association ends when ANY of: the client closes its TCP control conn,
    // the node relay stream dies (reader returns), or it goes idle past the
    // timeout (client vanished without closing). None of these leak the entry.
    let mut ctrl = [0u8; 1];
    tokio::select! {
        _ = async { while client.read(&mut ctrl).await.unwrap_or(0) > 0 {} } => {}
        _ = &mut reader => {}
        _ = async {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if meter.lock().unwrap().last_seen.elapsed() > UDP_IDLE_TIMEOUT {
                    break;
                }
            }
        } => {}
    }

    // Remove only OUR entry: a later associate from the same client IP may have
    // replaced it, and deleting that one would kill the successor's routing.
    {
        let mut assoc = hub.udp_assoc.lock().await;
        if assoc.get(&client_ip).is_some_and(|a| a.id == conn_id) {
            assoc.remove(&client_ip);
        }
    }
    writer.abort();
    reader.abort();
    Ok(())
}

/// BND address handed to the client for UDP datagrams: the configured public
/// proxy address if it parses (the relay is reachable there), else the local
/// address the client connected to with the relay socket's port.
fn udp_bnd_addr(hub: &Hub, relay: &UdpSocket, client: &TcpStream) -> SocketAddr {
    if let Some(pa) = hub.proxy_addr() {
        if let Ok(sa) = pa.parse::<SocketAddr>() {
            return sa;
        }
    }
    let port = relay.local_addr().map(|a| a.port()).unwrap_or(0);
    let ip = client
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::from([0u8, 0, 0, 0]));
    SocketAddr::new(ip, port)
}

/// Probe the upstream through its own tunnel without metering user traffic.
async fn probe_upstream(spec: UpstreamSpec, target: ProbeTarget) -> Result<ProbeOk, String> {
    let started = Instant::now();
    let tunnel = upstream::dial(&spec, &target.host, target.port, Duration::from_secs(10))
        .await
        .map_err(|error| error.to_string())?;
    let mut result = probe_stream(tunnel, &target).await?;
    result.latency_ms = Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32);
    Ok(result)
}

async fn probe_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    target: &ProbeTarget,
) -> Result<ProbeOk, String> {
    let started = Instant::now();
    let response = timeout(Duration::from_secs(3), async {
        let request = format!(
            "GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
            target.path, target.authority
        );
        stream.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        stream.take(4097).read_to_end(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    })
    .await
    .map_err(|_| "probe response timed out".to_string())?
    .map_err(|error| error.to_string())?;
    if response.len() > 4096 {
        return Err("probe response too large".to_string());
    }
    let text = String::from_utf8_lossy(&response);
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "invalid probe HTTP response".to_string())?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok())
        .ok_or_else(|| "invalid probe HTTP status".to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!("probe returned HTTP {status}"));
    }
    let exit_ip = body
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| "invalid exit IP in probe response".to_string())?
        .to_string();
    Ok(ProbeOk {
        exit_ip: Some(exit_ip),
        latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
        ..ProbeOk::default()
    })
}

/// The certificate fingerprint of the hub that keeps its database at `db`.
pub fn stored_fingerprint(db: &str) -> Option<String> {
    tls::load_fingerprint_from_dir(&db_parent_dir(db)).ok()
}

pub async fn enroll(args: EnrollArgs) -> Result<()> {
    let token = gen_token();
    let (store, db) = open_db(args.db)?;
    store.add_token(&token, &args.name)?;
    // With what the hub recorded when it last started, the new token becomes a
    // command to paste rather than a value to assemble one from.
    let addr = store.get_setting("public_node_addr")?;
    let fingerprint = stored_fingerprint(&db);
    match addr {
        Some(addr) => {
            let tls = fingerprint.is_some();
            let code = crate::joincode::encode(&addr, tls, fingerprint.as_deref(), Some(&token));
            println!("On the new device, run:\n");
            println!("  curl -fsSL {INSTALL_SH} | sh -s -- up {code}\n");
        }
        None => println!("enroll token for '{}': {token}", args.name),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Admin API + dashboard
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AdminCtx {
    hub: Arc<Hub>,
    token: String,
    admin_port: Option<u16>,
}

#[derive(Serialize)]
struct NodeInfo {
    id: String,
    name: String,
    fails: u32,
    since: i64,
    ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
    latency_ms: Option<u32>,
    bytes: u64,
    success_rate: Option<f64>,
    dials: u32,
    last_error: Option<String>,
    version: String,
    group: Option<String>,
}

#[derive(Serialize)]
struct ProxyEntry {
    name: String,
    /// Ready-to-use proxy URL pinned to this one device (endpoint + auth).
    url: String,
    ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
}

#[derive(Deserialize)]
struct ProxyQuery {
    /// `txt` => newline-delimited URLs (paste into a rotator); default JSON.
    format: Option<String>,
    /// Select devices, external proxies, or both. Defaults to devices for compatibility.
    kind: Option<String>,
}

#[derive(Serialize)]
struct UpstreamInfo {
    id: i64,
    name: String,
    scheme: String,
    host: String,
    port: u16,
    username: Option<String>,
    has_auth: bool,
    group: Option<String>,
    enabled: bool,
    status: String,
    exit_ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
    latency_ms: Option<u32>,
    last_checked: Option<i64>,
    last_error: Option<String>,
    active: u32,
    dials: u64,
    success_rate: Option<f64>,
    bytes: u64,
    created: i64,
    url: Option<String>,
}

#[derive(Serialize)]
struct PoolExit {
    id: String,
    kind: String,
    name: String,
    protocol: String,
    group: Option<String>,
    status: String,
    enabled: bool,
    ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
    latency_ms: Option<u32>,
    success_rate: Option<f64>,
    dials: u64,
    fails: u32,
    last_error: Option<String>,
    bytes: u64,
    active: u32,
    since: Option<i64>,
    last_checked: Option<i64>,
    version: Option<String>,
    endpoint: Option<String>,
    url: Option<String>,
    pubkey: Option<String>,
    /// Devices: address on the network, e.g. 198.19.0.2, and name there.
    address: Option<String>,
    hostname: Option<String>,
    /// Devices: does it let others use its internet connection? Always true for
    /// external proxies.
    share: bool,
}

#[derive(Deserialize)]
struct ImportReq {
    text: String,
    default_scheme: Option<String>,
    group: Option<String>,
    dry_run: Option<bool>,
}

#[derive(Deserialize)]
struct UpstreamPatch {
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_group_patch")]
    group: Option<Option<String>>,
    enabled: Option<bool>,
    url: Option<String>,
}

fn deserialize_group_patch<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct TestRouteReq {
    username: String,
}

#[derive(Serialize)]
struct ImportResult {
    line: usize,
    status: String,
    endpoint: Option<String>,
    id: Option<i64>,
    name: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct ImportResponse {
    imported: usize,
    duplicates: usize,
    errors: usize,
    results: Vec<ImportResult>,
}

#[derive(Serialize)]
struct TokenInfo {
    token: String,
    name: String,
    created: i64,
    /// One-paste join code for this token, or null if the hub does not know its
    /// public address yet (set --public-node-addr).
    join_code: Option<String>,
    /// May devices that join with it use the network, or only share?
    access: bool,
}

#[derive(Deserialize)]
struct NameReq {
    name: String,
    /// Tokens only. New ones grant access unless told not to.
    access: Option<bool>,
}

/// A change to a token. What is left out stays as it is.
#[derive(Deserialize)]
struct TokenChange {
    name: Option<String>,
    access: Option<bool>,
}

#[derive(Serialize)]
struct TokenResp {
    token: String,
}

#[derive(Deserialize)]
struct UserReq {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct PasswordUpdateReq {
    password: String,
}

/// Constant-time byte equality: ORs every byte difference so the comparison takes
/// the same time whether the mismatch is in the first byte or the last. A plain
/// `==` short-circuits on the first differing byte, leaking (via timing) how much
/// of a guessed admin token is correct. Length is not secret, so an early return
/// on length mismatch is fine.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// A session cookie, or HTTP Basic auth with any username and the admin token as
/// password. Compared in constant time so the token cannot be recovered by timing.
fn authed(headers: &HeaderMap, token: &str) -> bool {
    if session::signed_in(headers, token) {
        return true;
    }
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::proxy::parse_basic)
        .map(|(_, pass)| ct_eq(pass.as_bytes(), token.as_bytes()))
        .unwrap_or(false)
}

/// Guard for state-changing admin routes: valid Basic-auth token AND a custom
/// `X-Warren-Admin` header. The dashboard's own fetch() sets the header; a
/// cross-site page cannot (a custom header forces a CORS preflight the hub never
/// approves), so a malicious site holding the browser's cached Basic creds still
/// cannot drive a mutation. Non-browser clients (curl) just pass the header.
fn admin_mutate_ok(headers: &HeaderMap, token: &str) -> Result<(), StatusCode> {
    if !authed(headers, token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !headers.contains_key("x-warren-admin") {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

/// The dashboard, or the sign-in page for anyone who isn't signed in.
async fn dashboard(State(ctx): State<AdminCtx>, headers: HeaderMap) -> axum::response::Response {
    if !authed(&headers, &ctx.token) {
        return session::sign_in_page();
    }
    gzip::page(&headers).await
}

/// Admin API error serialized as JSON `{"error": "..."}` with the exact HTTP
/// status code so the dashboard and API clients can display actionable causes
/// instead of guessing from bare status codes.
struct ApiError(StatusCode, String);

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self(status, message.into())
    }
}

impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        let message = match status {
            StatusCode::UNAUTHORIZED => "admin authentication required",
            StatusCode::FORBIDDEN => "missing X-Warren-Admin header",
            StatusCode::INTERNAL_SERVER_ERROR => "internal server error",
            _ => status.canonical_reason().unwrap_or("request failed"),
        };
        Self(status, message.to_string())
    }
}

fn ise<E: std::fmt::Display>(e: E) -> ApiError {
    tracing::warn!(error = %e, "admin api error");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

async fn no_store(request: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// Join codes, commands and proxy URLs carry the hub's address, so nothing is said
/// while it may be known any moment. That lasts a few seconds after the start at most.
async fn address_first(
    State(ctx): State<AdminCtx>,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    if request.uri().path().starts_with("/api/") {
        address::known(&ctx.hub.public_ip).await;
    }
    next.run(request).await
}

async fn run_admin(listen: String, hub: Arc<Hub>, token: String) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("bind admin {listen}"))?;
    let bound_addr = listener.local_addr()?;
    let admin_port = bound_addr.port();
    if listen.ends_with(":0") {
        let _ = hub
            .store
            .set_setting("admin_listen", &bound_addr.to_string());
    }

    let ctx = AdminCtx {
        hub,
        token,
        admin_port: Some(admin_port),
    };

    let app = admin_router(ctx);
    tracing::info!(port = admin_port, "admin API + dashboard up");
    axum::serve(listener, app).await?;
    Ok(())
}

fn admin_router(ctx: AdminCtx) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route(
            "/api/session",
            post(session::sign_in).delete(session::sign_out),
        )
        .route("/api/upstreams", get(api_upstreams))
        .route("/api/upstreams/import", post(api_import_upstreams))
        .route("/api/upstreams/test", post(api_test_upstreams))
        .route("/api/upstreams/prune", post(api_prune_upstreams))
        .route(
            "/api/upstreams/:id",
            patch(api_patch_upstream).delete(api_delete_upstream),
        )
        .route("/api/upstreams/:id/test", post(api_test_upstream))
        .route("/api/pool", get(api_pool))
        .route("/api/test-route", post(api_test_route))
        .route("/api/info", get(api_info))
        .route("/api/nodes", get(api_nodes))
        .route("/api/proxies", get(api_proxies))
        .route("/api/tokens", get(api_list_tokens).post(api_create_token))
        .route(
            "/api/tokens/:token",
            delete(api_delete_token).patch(api_change_token),
        )
        .route("/api/users", get(api_list_users).post(api_create_user))
        .route(
            "/api/users/:username",
            delete(api_delete_user).patch(api_update_user_password),
        )
        .route("/api/pending", get(api_list_pending))
        .route("/api/pending/:pubkey/approve", post(api_approve_pending))
        .route("/api/pending/:pubkey", delete(api_deny_pending))
        .route("/api/node-keys", get(api_list_node_keys))
        .route(
            "/api/node-keys/:pubkey",
            delete(api_delete_node_key).patch(api_patch_node_key),
        )
        .route("/metrics", get(api_metrics))
        .route("/api/logs", get(api_logs))
        .layer(middleware::from_fn_with_state(ctx.clone(), address_first))
        .layer(middleware::from_fn(gzip::answers))
        .layer(middleware::from_fn(no_store))
        .with_state(ctx)
}

#[derive(Serialize)]
struct InfoJson {
    node_addr: Option<String>,
    proxy_addr: Option<String>,
    fingerprint: Option<String>,
    tls: bool,
    proxy_user: Option<String>,
    /// Password of the displayed proxy user, so the dashboard's copy commands are
    /// runnable as-is. The dashboard is admin-gated, so this is no more exposed
    /// than the enroll/admin tokens already shown.
    proxy_pass: Option<String>,
    install_url: String,
    /// Hub binary version, shown in the dashboard header.
    version: String,
    /// Actual bound ports for client introspection.
    node_port: u16,
    proxy_port: u16,
    admin_port: Option<u16>,
    /// Whether proxy authentication is required (at least one user exists).
    auth_required: bool,
    /// Count of devices waiting for approval.
    pending_count: usize,
    /// Whether node_addr/proxy_addr were auto-detected vs explicitly configured.
    addr_inferred: bool,
    /// Join code without a token: a device using it waits for approval.
    join_code: Option<String>,
}

fn proxy_address(hub: &Hub) -> Option<String> {
    Some(hub.proxy_addr().unwrap_or_else(|| {
        let bind = hub.proxy_bind_addr;
        let address = if bind.ip().is_unspecified() {
            SocketAddr::new(IpAddr::from([127, 0, 0, 1]), bind.port())
        } else {
            bind
        };
        address.to_string()
    }))
}

fn upstream_info(
    runtime: &UpstreamRuntime,
    stored: crate::store::StoredUpstream,
    proxy_url: Option<&str>,
    creds: Option<(&str, &str)>,
) -> UpstreamInfo {
    let status = upstream_routing_status(runtime);
    let exit = runtime.exit.lock().unwrap().clone();
    let total = runtime.dial_total.load(Ordering::Relaxed);
    let ok = runtime.dial_ok.load(Ordering::Relaxed);
    let url = proxy_url.map(|address| proxy_pin_url(creds, &stored.name, address));
    let last_checked = runtime.last_checked.load(Ordering::Relaxed);
    UpstreamInfo {
        id: stored.id,
        name: stored.name,
        scheme: stored.spec.scheme.to_string(),
        host: stored.spec.host,
        port: stored.spec.port,
        username: stored.spec.username.clone(),
        has_auth: stored.spec.username.is_some(),
        group: stored.group,
        enabled: stored.enabled,
        status,
        exit_ip: exit.exit_ip,
        country: exit.country,
        city: exit.city,
        latency_ms: exit.latency_ms,
        last_checked: (last_checked > 0).then_some(last_checked),
        last_error: runtime.last_error.lock().unwrap().clone(),
        active: runtime.load.total(),
        dials: total,
        success_rate: success_pct(ok, total),
        bytes: runtime.bytes.load(Ordering::Relaxed),
        created: stored.created,
        url,
    }
}

async fn api_upstreams(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    ctx.hub.reload_upstreams().await.map_err(ise)?;
    // Hoist address + first-user SQLite lookup before locking `upstreams` so
    // polling never runs N synchronous DB queries under the map lock.
    let proxy_url = proxy_address(&ctx.hub);
    let creds = ctx.hub.store.first_user().ok().flatten();
    let cred_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    let runtimes = ctx.hub.upstreams.lock().await;
    let mut rows = Vec::with_capacity(runtimes.len());
    for runtime in runtimes.values() {
        rows.push(upstream_info(
            runtime,
            runtime.stored.lock().unwrap().clone(),
            proxy_url.as_deref(),
            cred_ref,
        ));
    }
    drop(runtimes);
    rows.sort_by_key(|row| row.id);
    Ok(Json(serde_json::json!({"upstreams": rows})))
}

async fn api_import_upstreams(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Json(req): Json<ImportReq>,
) -> Result<Json<ImportResponse>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if !ctx.hub.store.auth_required().map_err(ise)? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            crate::store::NO_PROXY_USERS_ERR,
        ));
    }
    if req.text.len() > 256 * 1024 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "proxy list is too large — maximum size is 256 KiB",
        ));
    }
    if req.text.lines().count() > 2000 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many lines — import at most 2000 lines at a time",
        ));
    }

    if let Some(group) = req.group.as_deref() {
        Store::validate_group_name(group).map_err(|error| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("invalid group: {error}"),
            )
        })?;
    }
    let scheme: upstream::Scheme = req
        .default_scheme
        .as_deref()
        .unwrap_or("http")
        .parse()
        .map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid default_scheme — use http, https, socks4, socks4a, socks5, or socks5h",
            )
        })?;
    let parsed = upstream::parse_list(&req.text, scheme);
    let existing = ctx.hub.store.list_upstreams().map_err(ise)?;
    let mut known = HashMap::new();
    for row in &existing {
        known.entry(row.spec.endpoint()).or_insert(Some(row));
    }
    let mut taken = ctx.hub.store.names().map_err(ise)?;
    let mut results = Vec::with_capacity(parsed.len());
    let mut batch = Vec::<(usize, String, UpstreamSpec, Option<String>)>::new();
    let mut imported = 0;
    let mut duplicates = 0;
    let mut errors = 0;
    let dry_run = req.dry_run.unwrap_or(false);

    for (line, result) in parsed {
        let spec = match result {
            Ok(spec) => spec,
            Err(error) => {
                errors += 1;
                results.push(ImportResult {
                    line,
                    status: "error".into(),
                    endpoint: None,
                    id: None,
                    name: None,
                    error: Some(error.to_string()),
                });
                continue;
            }
        };
        // Known already, or from an earlier line.
        if let Some(row) = known.get(&spec.endpoint()) {
            duplicates += 1;
            results.push(ImportResult {
                line,
                status: "duplicate".into(),
                endpoint: Some(spec.to_url(true)),
                id: row.map(|row| row.id),
                name: row.map(|row| row.name.clone()),
                error: None,
            });
            continue;
        }
        known.insert(spec.endpoint(), None);

        let base_name = spec.default_name();
        let mut name = base_name.clone();
        let mut suffix = 2;
        while taken.contains(&name.to_ascii_lowercase()) {
            let ending = format!("-{suffix}");
            name = format!(
                "{}{}",
                &base_name[..base_name.len().min(63 - ending.len())],
                ending
            );
            suffix += 1;
        }
        taken.insert(name.to_ascii_lowercase());
        let endpoint = Some(spec.to_url(true));
        if dry_run {
            results.push(ImportResult {
                line,
                status: "valid".into(),
                endpoint,
                id: None,
                name: Some(name),
                error: None,
            });
        } else {
            let index = results.len();
            results.push(ImportResult {
                line,
                status: "pending".into(),
                endpoint,
                id: None,
                name: Some(name.clone()),
                error: None,
            });
            batch.push((index, name, spec, req.group.clone()));
        }
    }

    if !dry_run && !batch.is_empty() {
        let rows: Vec<_> = batch
            .iter()
            .map(|(_, name, spec, group)| (name.clone(), spec.clone(), group.clone()))
            .collect();
        let outcomes = match ctx.hub.store.add_upstreams(&rows) {
            Ok(outcomes) => outcomes,
            Err(error) if error.to_string().contains(crate::store::NO_PROXY_USERS_ERR) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    crate::store::NO_PROXY_USERS_ERR,
                ));
            }
            Err(error) => return Err(ise(error)),
        };
        for ((index, _, spec, _), outcome) in batch.into_iter().zip(outcomes) {
            let result = &mut results[index];
            match outcome {
                Ok(AddUpstream::Inserted(id)) => {
                    imported += 1;
                    result.status = "imported".into();
                    result.id = Some(id);
                }
                Ok(AddUpstream::Duplicate(id)) => {
                    duplicates += 1;
                    result.status = "duplicate".into();
                    result.id = Some(id);
                    result.name = ctx
                        .hub
                        .store
                        .get_upstream(id)
                        .map_err(ise)?
                        .map(|row| row.name);
                }
                Err(error) => {
                    errors += 1;
                    result.status = "error".into();
                    result.name = None;
                    result.error = Some(error);
                }
            }
            result.endpoint = Some(spec.to_url(true));
        }
    }
    if imported > 0 {
        ctx.hub.reload_upstreams().await.map_err(ise)?;
        ctx.hub.probe_due().await;
    }
    Ok(Json(ImportResponse {
        imported,
        duplicates,
        errors,
        results,
    }))
}

async fn api_patch_upstream(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpstreamPatch>,
) -> Result<Json<UpstreamInfo>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    let current = ctx
        .hub
        .store
        .get_upstream(id)
        .map_err(ise)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "external proxy not found"))?;
    let spec = if let Some(url) = req.url.as_deref() {
        Some(
            upstream::parse_line(url, current.spec.scheme).map_err(|error| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("invalid proxy url: {error}"),
                )
            })?,
        )
    } else {
        None
    };
    let update = UpstreamUpdate {
        name: req.name.as_deref(),
        group: req.group.as_ref().map(|g| g.as_deref()),
        enabled: req.enabled,
        spec: spec.as_ref(),
    };
    match ctx.hub.store.update_upstream(id, update) {
        Ok(true) => {}
        Ok(false) => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "external proxy not found",
            ))
        }
        Err(error) => {
            let message = error.to_string();
            return Err(if error.downcast_ref::<rusqlite::Error>().is_some() {
                ise(error)
            } else if message.contains("already in use") {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "name already used by another exit — choose a different name",
                )
            } else if message.contains("already imported") {
                ApiError::new(StatusCode::CONFLICT, "proxy endpoint is already imported")
            } else {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
            });
        }
    }
    ctx.hub.reload_upstreams().await.map_err(ise)?;
    if req.enabled != Some(false) {
        ctx.hub.probe_due().await;
    }
    let runtime = ctx
        .hub
        .upstreams
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "external proxy not found"))?;
    let proxy_url = proxy_address(&ctx.hub);
    let creds = ctx.hub.store.first_user().ok().flatten();
    let stored = runtime.stored.lock().unwrap().clone();
    Ok(Json(upstream_info(
        &runtime,
        stored,
        proxy_url.as_deref(),
        creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
    )))
}

async fn api_test_upstream(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<UpstreamInfo>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    ctx.hub.reload_upstreams().await.map_err(ise)?;
    let runtime = ctx
        .hub
        .upstreams
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "external proxy not found"))?;
    let _ = ctx.hub.probe_one(&runtime).await;
    let proxy_url = proxy_address(&ctx.hub);
    let creds = ctx.hub.store.first_user().ok().flatten();
    let stored = runtime.stored.lock().unwrap().clone();
    Ok(Json(upstream_info(
        &runtime,
        stored,
        proxy_url.as_deref(),
        creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
    )))
}

async fn api_test_upstreams(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    ctx.hub.reload_upstreams().await.map_err(ise)?;
    let started = ctx.hub.start_probes(true).await;
    Ok(Json(serde_json::json!({"started": started})))
}

async fn api_prune_upstreams(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    // Hold `upstreams` across status selection, SQLite deletion, and map
    // eviction so an in-flight probe recovery or reload cannot race with prune.
    let mut current = ctx.hub.upstreams.lock().await;
    let ids: Vec<i64> = current
        .iter()
        .filter_map(|(id, runtime)| (*runtime.status.lock().unwrap() == "down").then_some(*id))
        .collect();
    let removed = ctx.hub.store.prune_upstreams(&ids).map_err(ise)?;
    for id in &ids {
        current.remove(id);
    }
    Ok(Json(serde_json::json!({"removed": removed})))
}

async fn api_delete_upstream(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if !ctx.hub.store.delete_upstream(id).map_err(ise)? {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "external proxy not found",
        ));
    }
    ctx.hub.reload_upstreams().await.map_err(ise)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn api_pool(State(ctx): State<AdminCtx>, headers: HeaderMap) -> Result<Response, ApiError> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    // With thousands of exits the answer takes tens of milliseconds to build. A thread
    // that carries traffic can hold up everyone for that long, since it may be the one
    // that waits for the network, so this goes elsewhere. Nothing stays locked
    // meanwhile either: every new connection needs these to choose its exit.
    let nodes = ctx.hub.nodes.lock().await.clone();
    let bytes = ctx.hub.node_bytes.lock().await.clone();
    let stats = ctx.hub.node_stats.lock().await.clone();
    let external = ctx.hub.upstreams.lock().await.values().cloned().collect();
    let build = move || {
        let exits = pool_exits(&ctx.hub, &nodes, &bytes, &stats, external);
        axum::response::IntoResponse::into_response(Json(exits))
    };
    tokio::task::spawn_blocking(build).await.map_err(ise)
}

fn pool_exits(
    hub: &Hub,
    nodes: &[Arc<NodeEntry>],
    bytes: &HashMap<String, u64>,
    stats: &NodeStats,
    external: Vec<Arc<UpstreamRuntime>>,
) -> serde_json::Value {
    let mut exits = Vec::new();
    let proxy_url = proxy_address(hub);
    let creds = hub.store.first_user().ok().flatten();
    for node in nodes.iter() {
        let report = node.info.lock().unwrap().clone();
        let (ok, total, error) = stats.get(&node.id.0).cloned().unwrap_or_default();
        exits.push(PoolExit {
            id: format!("node:{}", node.id.0),
            kind: "device".into(),
            name: node.name.clone(),
            protocol: "device".into(),
            group: node.group.clone(),
            status: if effective_fails(
                node.fails.load(Ordering::Relaxed),
                node.last_fail.load(Ordering::Relaxed),
                unix_now(),
            ) >= UNHEALTHY_AT
            {
                "degraded"
            } else {
                "online"
            }
            .into(),
            enabled: true,
            ip: report.ip,
            country: report.country,
            city: report.city,
            latency_ms: report.latency_ms,
            success_rate: success_pct(ok.into(), total.into()),
            dials: total as u64,
            fails: effective_fails(
                node.fails.load(Ordering::Relaxed),
                node.last_fail.load(Ordering::Relaxed),
                unix_now(),
            ),
            last_error: error,
            bytes: bytes.get(&node.id.0).copied().unwrap_or(0),
            active: node.load.total(),
            since: Some(node.since),
            last_checked: None,
            version: Some(node.agent_version.clone()),
            endpoint: None,
            url: proxy_url.as_deref().map(|proxy| {
                proxy_pin_url(
                    creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
                    &node.name,
                    proxy,
                )
            }),
            pubkey: Some(node.pubkey.clone()),
            address: node.addr.map(|a| peers::addr_ip(a).to_string()),
            hostname: node
                .addr
                .map(|_| format!("{}.{DEVICE_DOMAIN}", peers::label(&node.name))),
            share: node.share.load(Ordering::Relaxed),
        });
    }
    let mut upstream_exits: Vec<(i64, PoolExit)> = Vec::new();
    for runtime in &external {
        let stored = runtime.stored.lock().unwrap().clone();
        let report = runtime.exit.lock().unwrap().clone();
        let mut endpoint = stored.spec.clone();
        endpoint.username = None;
        endpoint.password = None;
        let status = upstream_routing_status(runtime);
        let status = if status == "healthy" {
            "online".to_string()
        } else {
            status
        };
        let id = stored.id;
        upstream_exits.push((
            id,
            PoolExit {
                id: format!("up:{id}"),
                kind: "external".into(),
                name: stored.name.clone(),
                protocol: stored.spec.scheme.to_string(),
                group: stored.group.clone(),
                status,
                enabled: stored.enabled,
                ip: report.exit_ip,
                country: report.country,
                city: report.city,
                latency_ms: report.latency_ms,
                success_rate: {
                    let total = runtime.dial_total.load(Ordering::Relaxed);
                    (total > 0).then(|| {
                        runtime.dial_ok.load(Ordering::Relaxed) as f64 * 100.0 / total as f64
                    })
                },
                dials: runtime.dial_total.load(Ordering::Relaxed),
                fails: effective_fails(
                    runtime.fails.load(Ordering::Relaxed),
                    runtime.last_fail.load(Ordering::Relaxed),
                    unix_now(),
                ),
                last_error: runtime.last_error.lock().unwrap().clone(),
                bytes: runtime.bytes.load(Ordering::Relaxed),
                active: runtime.load.total(),
                since: None,
                last_checked: {
                    let ts = runtime.last_checked.load(Ordering::Relaxed);
                    (ts > 0).then_some(ts)
                },
                version: None,
                endpoint: Some(endpoint.to_url(true)),
                url: proxy_url.as_deref().map(|proxy| {
                    proxy_pin_url(
                        creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
                        &stored.name,
                        proxy,
                    )
                }),
                pubkey: None,
                address: None,
                hostname: None,
                share: true,
            },
        ));
    }
    upstream_exits.sort_by_key(|(id, _)| *id);
    exits.extend(upstream_exits.into_iter().map(|(_, exit)| exit));
    serde_json::json!({"exits": exits})
}

async fn api_test_route(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Json(req): Json<TestRouteReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    let (base, route) = parse_route(&req.username);
    if ctx.hub.store.auth_required().map_err(ise)?
        && !ctx
            .hub
            .store
            .list_users()
            .map_err(ise)?
            .contains(&base.to_string())
    {
        // Keep HTTP 401 reserved for admin authentication so the dashboard does
        // not treat a typoed proxy username as an expired admin session.
        return Ok(Json(serde_json::json!({
            "ok": false,
            "exit_ip": null,
            "exit_name": null,
            "exit_kind": null,
            "country": null,
            "latency_ms": null,
            "error": "unknown proxy user"
        })));
    }
    let (mut exits, session_key) = ctx.hub.route_exits(route).await;
    let target = ctx.hub.probe_target.clone();
    ctx.hub.rank_exits(&mut exits, &target.host);
    let deadline = tokio::time::Instant::now() + ROUTE_DIAL_BUDGET;
    let mut response = serde_json::json!({
        "ok": false, "exit_ip": null, "exit_name": null, "exit_kind": null,
        "country": null, "latency_ms": null, "error": "no matching healthy exits"
    });
    for exit in exits {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Some(_active) = exit.slot(For::Client) else {
            continue;
        };
        let started = Instant::now();
        let (kind, result) = match exit.id {
            ExitId::Upstream(id) => {
                let runtime = ctx.hub.upstreams.lock().await.get(&id).cloned();
                let Some(runtime) = runtime else { continue };
                let result = tokio::time::timeout_at(deadline, ctx.hub.probe_one(&runtime))
                    .await
                    .unwrap_or_else(|_| Err("probe timed out".to_string()));
                ("external", result)
            }
            ExitId::Node(_) => {
                let result = match ctx
                    .hub
                    .dial_exit(
                        &exit,
                        &target.host,
                        target.port,
                        remaining.min(Duration::from_secs(10)),
                    )
                    .await
                {
                    Ok(stream) => tokio::time::timeout_at(deadline, probe_stream(stream, &target))
                        .await
                        .unwrap_or_else(|_| Err("probe timed out".to_string())),
                    Err(error) => Err(error),
                };
                ("device", result)
            }
        };
        match result {
            Ok(probe) => {
                if let Some(key) = &session_key {
                    ctx.hub.set_session(key, &exit.name).await;
                }
                return Ok(Json(serde_json::json!({
                    "ok": true,
                    "exit_ip": probe.exit_ip,
                    "exit_name": exit.name,
                    "exit_kind": kind,
                    "country": probe.country.or(exit.country),
                    "latency_ms": probe.latency_ms.unwrap_or_else(|| started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                    "error": null
                })));
            }
            Err(error) => {
                response = serde_json::json!({
                    "ok": false, "exit_ip": null, "exit_name": exit.name, "exit_kind": kind,
                    "country": exit.country, "latency_ms": null, "error": error
                })
            }
        }
    }
    Ok(Json(response))
}

async fn api_info(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<InfoJson>, StatusCode> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (proxy_user, proxy_pass) = match ctx.hub.store.first_user().ok().flatten() {
        Some((u, p)) => (Some(u), Some(p)),
        None => (None, None),
    };
    let auth_required = ctx.hub.store.auth_required().unwrap_or(false);
    let pending_count = ctx.hub.store.list_pending().unwrap_or_default().len();
    let node_addr = ctx.hub.node_addr();
    let join_code = node_addr.as_deref().map(|addr| {
        let tls = ctx.hub.tls.is_some();
        crate::joincode::encode(addr, tls, ctx.hub.fingerprint.as_deref(), None)
    });

    Ok(Json(InfoJson {
        node_addr,
        proxy_addr: ctx.hub.proxy_addr(),
        fingerprint: ctx.hub.fingerprint.clone(),
        tls: ctx.hub.tls.is_some(),
        proxy_user,
        proxy_pass,
        install_url: INSTALL_SH.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        node_port: ctx.hub.node_port,
        proxy_port: ctx.hub.proxy_port,
        admin_port: ctx.admin_port,
        auth_required,
        pending_count,
        addr_inferred: ctx.hub.public_ip.borrow().get().is_some(),
        join_code,
    }))
}

async fn api_nodes(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<Vec<NodeInfo>>, StatusCode> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(ctx.hub.list_node_info().await))
}

/// Build a ready-to-use proxy URL that pins ONE device via the `user+name`
/// route. With a proxy user set it embeds `user:pass`; with none (open ports),
/// an empty base still parses to the device pin, so the URL stays usable.
fn proxy_pin_url(creds: Option<(&str, &str)>, name: &str, proxy: &str) -> String {
    match creds {
        Some((u, p)) => format!("http://{u}+{name}:{p}@{proxy}"),
        None => format!("http://+{name}@{proxy}"),
    }
}

/// Every live node as a per-device-pinned proxy URL, in one call, so a scraper
/// or rotator can pull the whole pool at once instead of copying each node by
/// hand. Same admin auth as `/api/nodes`; the URLs embed the proxy password,
/// exactly what `/api/info` and the dashboard already expose. Uses the first
/// proxy user's credentials (like the dashboard's copy buttons). `?format=txt`
/// returns one URL per line; default is JSON with geo fields.
async fn api_proxies(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Query(q): Query<ProxyQuery>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    let creds = ctx.hub.store.first_user().ok().flatten();
    let cred_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    let proxy = proxy_address(&ctx.hub).expect("proxy address always has a bound-port fallback");
    let kind = q.kind.as_deref().unwrap_or("device");
    if !matches!(kind, "all" | "device" | "external") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid kind — use all, device, or external",
        ));
    }
    let mut entries: Vec<ProxyEntry> = if kind == "external" {
        Vec::new()
    } else {
        ctx.hub
            .list_node_info()
            .await
            .into_iter()
            .map(|n| ProxyEntry {
                url: proxy_pin_url(cred_ref, &n.name, &proxy),
                name: n.name,
                ip: n.ip,
                country: n.country,
                city: n.city,
            })
            .collect()
    };
    if matches!(kind, "all" | "external") {
        let runtimes = ctx.hub.upstreams.lock().await;
        entries.extend(runtimes.values().filter_map(|runtime| {
            let stored = runtime.stored.lock().unwrap().clone();
            if !stored.enabled
                || !matches!(
                    upstream_routing_status(runtime).as_str(),
                    "healthy" | "degraded"
                )
            {
                return None;
            }
            let report = runtime.exit.lock().unwrap().clone();
            Some(ProxyEntry {
                url: proxy_pin_url(cred_ref, &stored.name, &proxy),
                name: stored.name,
                ip: report.exit_ip,
                country: report.country,
                city: report.city,
            })
        }));
    }
    if q.format.as_deref() == Some("txt") {
        let body = entries
            .iter()
            .map(|e| e.url.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        return Ok((
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            )],
            body,
        )
            .into_response());
    }
    Ok(Json(entries).into_response())
}

/// Recent hub log lines (bounded ring) for the dashboard's log pane. Same admin
/// token as the rest of the admin server.
async fn api_logs(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<Vec<String>>, StatusCode> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(crate::logbuf::recent()))
}

/// Prometheus text exposition of hub state (gated by the admin token, like the
/// rest of the admin server). Built from counters already tracked.
async fn api_metrics(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let h = &ctx.hub;
    let nodes = h.list_node_info().await;
    let user_bytes = h.user_bytes.lock().await.clone();
    let udp_assocs = h.udp_assoc.lock().await.len();
    // Label values here are node ids / usernames (alnum + '-' + '_'); escape the
    // few metachars Prometheus cares about to stay well-formed regardless.
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let mut o = String::new();
    o.push_str("# HELP warren_nodes_online Connected nodes.\n# TYPE warren_nodes_online gauge\n");
    o.push_str(&format!("warren_nodes_online {}\n", nodes.len()));
    o.push_str("# HELP warren_udp_associations Active UDP associations.\n# TYPE warren_udp_associations gauge\n");
    o.push_str(&format!("warren_udp_associations {udp_assocs}\n"));
    o.push_str("# HELP warren_node_bytes_total Bytes relayed per node.\n# TYPE warren_node_bytes_total counter\n");
    for n in &nodes {
        o.push_str(&format!(
            "warren_node_bytes_total{{node=\"{}\"}} {}\n",
            esc(&n.id),
            n.bytes
        ));
    }
    o.push_str("# HELP warren_node_dials_total Dial attempts per node.\n# TYPE warren_node_dials_total counter\n");
    o.push_str("# HELP warren_node_fails Consecutive dial failures per node.\n# TYPE warren_node_fails gauge\n");
    for n in &nodes {
        o.push_str(&format!(
            "warren_node_dials_total{{node=\"{}\"}} {}\n",
            esc(&n.id),
            n.dials
        ));
        o.push_str(&format!(
            "warren_node_fails{{node=\"{}\"}} {}\n",
            esc(&n.id),
            n.fails
        ));
    }
    o.push_str("# HELP warren_user_bytes_total Bytes relayed per proxy user.\n# TYPE warren_user_bytes_total counter\n");
    for (user, bytes) in &user_bytes {
        o.push_str(&format!(
            "warren_user_bytes_total{{user=\"{}\"}} {}\n",
            esc(user),
            bytes
        ));
    }
    Ok(o)
}

async fn api_list_tokens(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<Vec<TokenInfo>>, ApiError> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    let rows = ctx.hub.store.list_tokens().map_err(ise)?;
    let node_addr = ctx.hub.node_addr();
    let tls = ctx.hub.tls.is_some();
    let fp = ctx.hub.fingerprint.clone();
    Ok(Json(
        rows.into_iter()
            .map(|(token, name, created)| {
                let join_code = node_addr
                    .as_deref()
                    .map(|addr| crate::joincode::encode(addr, tls, fp.as_deref(), Some(&token)));
                TokenInfo {
                    access: ctx.hub.store.token_access(&token).unwrap_or(false),
                    token,
                    name,
                    created,
                    join_code,
                }
            })
            .collect(),
    ))
}

async fn api_create_token(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Json(req): Json<NameReq>,
) -> Result<Json<TokenResp>, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if let Err(error) = Store::validate_token_name(&req.name) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, error.to_string()));
    }
    let token = gen_token();
    ctx.hub.store.add_token(&token, &req.name).map_err(ise)?;
    if let Some(access) = req.access {
        ctx.hub
            .store
            .set_token_access(&token, access)
            .map_err(ise)?;
    }
    Ok(Json(TokenResp { token }))
}

async fn api_delete_token(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if !ctx.hub.store.delete_token(&token).map_err(ise)? {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "enrollment token not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Rename a token, which relabels its group, or change what devices joining with
/// it may do. The label is re-read from the token name only when a node
/// (re)connects, so already-connected nodes keep the old group label until then.
async fn api_change_token(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Json(req): Json<TokenChange>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    let store = &ctx.hub.store;
    let mut found = false;
    if let Some(name) = &req.name {
        if let Err(error) = Store::validate_token_name(name) {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, error.to_string()));
        }
        found |= store.rename_token(&token, name).map_err(ise)?;
    }
    if let Some(access) = req.access {
        found |= store.set_token_access(&token, access).map_err(ise)?;
    }
    if found {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "enrollment token not found",
        ))
    }
}

#[derive(Serialize)]
struct UserInfo {
    username: String,
    password: String,
    bytes: u64,
}

async fn api_list_users(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserInfo>>, ApiError> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    let bytes = ctx.hub.user_bytes.lock().await.clone();
    Ok(Json(
        ctx.hub
            .store
            .list_users_with_passwords()
            .map_err(ise)?
            .into_iter()
            .map(|(username, password)| {
                let b = bytes.get(&username).copied().unwrap_or(0);
                UserInfo {
                    username,
                    password,
                    bytes: b,
                }
            })
            .collect(),
    ))
}

async fn api_create_user(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Json(req): Json<UserReq>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    // Invalid input (empty, reserved routing markers) is the caller's mistake:
    // 400, not the 500 that mapping store validation errors through `ise` gives.
    if let Err(error) = Store::validate_username(&req.username, &req.password) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, error.to_string()));
    }
    if !ctx
        .hub
        .store
        .create_user(&req.username, &req.password)
        .map_err(ise)?
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "proxy user already exists — rotate its password instead",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn api_delete_user(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    match ctx.hub.store.delete_user(&username) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(ApiError::new(StatusCode::NOT_FOUND, "proxy user not found")),
        Err(error) if error.to_string().contains("final proxy user") => Err(ApiError::new(
            StatusCode::CONFLICT,
            "can't delete the last proxy user while external proxies exist — add another user first",
        )),
        Err(error) => Err(ise(error)),
    }
}

async fn api_update_user_password(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<PasswordUpdateReq>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    // Validate the new password (username is already in DB, so only validate password)
    if req.password.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "password cannot be empty",
        ));
    }
    // Check if user exists
    let users = ctx.hub.store.list_users().map_err(ise)?;
    if !users.contains(&username) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "proxy user not found"));
    }
    // Update the password by calling add_user (which does INSERT OR REPLACE)
    ctx.hub
        .store
        .add_user(&username, &req.password)
        .map_err(ise)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct PendingInfo {
    pubkey: String,
    name: String,
    code: String,
    /// The code the device shows and puts in its approval link.
    approve_code: String,
    first_seen: i64,
}

#[derive(Serialize)]
struct NodeKeyInfo {
    pubkey: String,
    name: String,
    approved_at: i64,
    /// May the device use the network, or only share its connection?
    access: bool,
    /// Its address on the network, once it has connected.
    address: Option<String>,
}

/// What a device may do, set when approving it or later.
#[derive(Deserialize)]
struct AccessReq {
    access: bool,
}

async fn api_list_pending(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<Vec<PendingInfo>>, ApiError> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    let rows = ctx.hub.store.list_pending().map_err(ise)?;
    Ok(Json(
        rows.into_iter()
            .map(|(pubkey, name, code, first_seen)| PendingInfo {
                approve_code: approve_code_for(&pubkey, ctx.hub.fingerprint.as_deref()),
                pubkey,
                name,
                code,
                first_seen,
            })
            .collect(),
    ))
}

/// The approval code for a stored (hex) key.
pub(crate) fn approve_code_for(pubkey: &str, fingerprint: Option<&str>) -> String {
    identity::approve_code(&hex::decode(pubkey).unwrap_or_default(), fingerprint)
}

/// Approve a waiting device. Without a body it only shares its connection, as
/// before 0.6.
async fn api_approve_pending(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    let access = !body.is_empty()
        && serde_json::from_slice::<AccessReq>(&body)
            .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error.to_string()))?
            .access;
    let Some((_, name, ..)) = ctx
        .hub
        .store
        .list_pending()
        .map_err(ise)?
        .into_iter()
        .find(|(pk, ..)| pk == &pubkey)
    else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "pending device request not found",
        ));
    };
    match ctx.hub.store.approve_node(&pubkey, &name, access) {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(error) if error.to_string().contains("already in use") => Err(ApiError::new(
            StatusCode::CONFLICT,
            "name already used by another exit — rename the conflicting exit first",
        )),
        Err(error) => Err(ise(error)),
    }
}

async fn api_deny_pending(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if !ctx.hub.store.delete_pending(&pubkey).map_err(ise)? {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "pending device request not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn api_list_node_keys(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
) -> Result<Json<Vec<NodeKeyInfo>>, ApiError> {
    if !authed(&headers, &ctx.token) {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    let rows = ctx.hub.store.list_nodes().map_err(ise)?;
    Ok(Json(
        rows.into_iter()
            .map(|node| NodeKeyInfo {
                pubkey: node.pubkey,
                name: node.name,
                approved_at: node.approved_at,
                access: node.access,
                address: node.addr.map(|a| peers::addr_ip(a).to_string()),
            })
            .collect(),
    ))
}

/// Let a device use the network, or limit it to sharing. Applies to its next
/// connection; ones already open are left alone.
async fn api_patch_node_key(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
    Json(req): Json<AccessReq>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if !ctx
        .hub
        .store
        .set_node_access(&pubkey, req.access)
        .map_err(ise)?
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "device not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn api_delete_node_key(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin_mutate_ok(&headers, &ctx.token)?;
    if !ctx.hub.store.delete_node(&pubkey).map_err(ise)? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "device key not found"));
    }
    // Reconnection is already blocked by the deleted key; also tear down any link
    // still live so a captured session stops proxying immediately.
    let dropped = ctx.hub.disconnect_node(&pubkey).await;
    if dropped > 0 {
        tracing::info!(%pubkey, count = dropped, "revoked node key; tore down live link(s)");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Add `e` to the node list, displacing any existing entry for the same node id.
/// A node holds exactly one live link; when it reconnects (same id, fresh
/// conn_seq) the new connection supersedes the old, so a half-open duplicate
/// never lingers in the routable set waiting to be reaped alongside the live one.
fn displace_and_push<N: Borrow<NodeEntry>>(nodes: &mut Vec<N>, e: N) {
    nodes.retain(|n| n.borrow().id != e.borrow().id);
    nodes.push(e);
}

/// Remove the entry matching exactly this (id, conn_seq). Returns true if another
/// entry for the same id is still present, so the caller keeps that node's per-id
/// counters. Matching on conn_seq (not id alone) is what stops a stale connection
/// reap from evicting a live reconnected connection that shares the id.
fn remove_conn<N: Borrow<NodeEntry>>(nodes: &mut Vec<N>, id: &NodeId, conn_seq: u64) -> bool {
    nodes.retain(|n| !(n.borrow().id == *id && n.borrow().conn_seq == conn_seq));
    nodes.iter().any(|n| n.borrow().id == *id)
}

#[cfg(test)]
mod tests {
    use super::{
        admin_mutate_ok, admin_router, ct_eq, displace_and_push, effective_fails, parse_route,
        proxy_pin_url, remove_conn, route_rank, success_pct, unix_now, watch, AdminCtx, Hub, Load,
        NodeEntry, NodeId, NodeReport, ProbeFn, ProbeOk, ProbeTarget, PublicIp, Route,
        HEALTH_WINDOW_SECS, UNHEALTHY_AT,
    };
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use base64::Engine as _;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, Notify};

    pub(super) async fn start_admin(hub: Arc<Hub>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = admin_router(AdminCtx {
            hub,
            token: "secret".into(),
            admin_port: Some(address.port()),
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        address
    }

    pub(super) fn test_hub(store: Arc<crate::store::Store>, probe: ProbeFn) -> Arc<Hub> {
        Arc::new(Hub {
            store,
            tls: None,
            public_node_addr: None,
            public_proxy_addr: None,
            public_ip: watch::channel(PublicIp::Unknown).1,
            dashboard: (None, None),
            fingerprint: None,
            node_port: 0,
            proxy_port: 18080,
            proxy_bind_addr: "127.0.0.1:18080".parse().unwrap(),
            udp_relay: None,
            udp_assoc: tokio::sync::Mutex::new(HashMap::new()),
            nodes: tokio::sync::Mutex::default(),
            upstreams: tokio::sync::Mutex::new(HashMap::new()),
            probe,
            probe_target: super::ProbeTarget::parse(super::DEFAULT_PROBE_URL).unwrap(),
            geo_lookup: Arc::new(|_| Box::pin(async { None })),
            geo_cache: tokio::sync::Mutex::new(HashMap::new()),
            probe_slots: Arc::new(tokio::sync::Semaphore::new(8)),
            bg_probe_gate: tokio::sync::Mutex::new(()),
            pending: tokio::sync::Mutex::new(HashMap::new()),
            rr: std::sync::atomic::AtomicUsize::new(0),
            conn_seq: std::sync::atomic::AtomicU64::new(1),
            sessions: tokio::sync::Mutex::new(HashMap::new()),
            node_bytes: tokio::sync::Mutex::new(HashMap::new()),
            user_bytes: tokio::sync::Mutex::new(HashMap::new()),
            node_stats: tokio::sync::Mutex::new(HashMap::new()),
            node_conns: Mutex::new(HashMap::new()),
            last_auth: Mutex::new(HashMap::new()),
            joins: super::joins::Joins::new(),
        })
    }

    pub(super) async fn admin_request(
        address: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: &str,
        authorized: bool,
        mutate: bool,
    ) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let token = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let auth_header = if authorized {
            format!("Authorization: Basic {token}\r\n")
        } else {
            String::new()
        };
        let admin_header = if mutate { "X-Warren-Admin: 1\r\n" } else { "" };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_header}{admin_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response).into_owned();
        let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|status| status.parse().ok())
            .unwrap();
        (status, head.to_string(), body.to_string())
    }

    #[tokio::test]
    async fn upstream_import_api_dry_run_commit_duplicates_and_headers() {
        use crate::upstream::UpstreamSpec;

        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let probe: ProbeFn = Arc::new(|_: UpstreamSpec| {
            Box::pin(async {
                Ok(ProbeOk {
                    exit_ip: Some("198.51.100.9".into()),
                    latency_ms: Some(12),
                    ..ProbeOk::default()
                })
            })
        });
        let hub = test_hub(store.clone(), probe);
        let api_hub = hub.clone();
        let address = start_admin(hub).await;

        let (status, _, _) =
            admin_request(address, "GET", "/api/upstreams", "", false, false).await;
        assert_eq!(status, 401);
        let (status, _, _) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            r#"{"text":"http://127.0.0.1:8080"}"#,
            true,
            false,
        )
        .await;
        assert_eq!(status, 403);

        let duplicate_lines = "http://127.0.0.1:8080\nhttp://127.0.0.1:8080";
        let dry_body = serde_json::json!({"text": duplicate_lines, "dry_run": true}).to_string();
        let (status, headers, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            &dry_body,
            true,
            true,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store"));
        let dry: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(dry["imported"], 0);
        assert_eq!(dry["duplicates"], 1);
        assert_eq!(dry["results"][0]["status"], "valid");
        assert_eq!(store.list_upstreams().unwrap().len(), 0);

        let commit_body = serde_json::json!({"text": duplicate_lines}).to_string();
        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            &commit_body,
            true,
            true,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let committed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(committed["imported"], 1);
        assert_eq!(committed["duplicates"], 1);
        assert_eq!(store.list_upstreams().unwrap().len(), 1);

        let id = committed["results"][0]["id"].as_i64().unwrap();
        api_hub
            .record_probe(
                id,
                Ok(ProbeOk {
                    exit_ip: Some("198.51.100.9".into()),
                    ..ProbeOk::default()
                }),
            )
            .await;
        let (status, _, body) = admin_request(
            address,
            "GET",
            "/api/proxies?kind=external",
            "",
            true,
            false,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let proxies: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            proxies[0]["url"].as_str().unwrap().contains("u+")
                && proxies[0]["url"]
                    .as_str()
                    .unwrap()
                    .contains("127.0.0.1:18080")
        );

        let (status, _, _) = admin_request(address, "DELETE", "/api/users/u", "", true, true).await;
        assert_eq!(status, 409);
    }

    #[tokio::test]
    async fn upstream_admin_api_patch_test_pool_export_prune_and_delete() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "external", 8080);
        let other = add_test_upstream(&store, "other", 8081);
        store.approve_node("device-key", "device", true).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let hub = test_hub(
            store.clone(),
            Arc::new(move |_| {
                hook_calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async {
                    Ok(ProbeOk {
                        exit_ip: Some("198.51.100.9".into()),
                        country: Some("US".into()),
                        latency_ms: Some(12),
                        ..ProbeOk::default()
                    })
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        let mut node = entry("device-id", 1);
        node.name = "device".into();
        node.pubkey = "device-key".into();
        node.fails.store(3, Ordering::Relaxed);
        node.last_fail.store(unix_now(), Ordering::Relaxed);
        hub.add_node(node).await;
        let address = start_admin(hub.clone()).await;
        let path = format!("/api/upstreams/{id}");
        let test_path = format!("{path}/test");
        let mutations = [
            ("PATCH", path.as_str(), "{}"),
            ("POST", test_path.as_str(), ""),
            ("POST", "/api/upstreams/test", ""),
            ("POST", "/api/upstreams/prune", ""),
            ("POST", "/api/test-route", r#"{"username":"u"}"#),
            ("DELETE", path.as_str(), ""),
        ];
        for (method, route, body) in mutations {
            let (status, headers, _) =
                admin_request(address, method, route, body, false, true).await;
            assert_eq!(status, 401, "{method} {route}");
            assert!(headers
                .to_ascii_lowercase()
                .contains("cache-control: no-store"));
            let (status, _, _) = admin_request(address, method, route, body, true, false).await;
            assert_eq!(status, 403, "{method} {route}");
        }
        for route in ["/api/upstreams", "/api/pool", "/api/proxies?kind=all"] {
            assert_eq!(
                admin_request(address, "GET", route, "", false, false)
                    .await
                    .0,
                401
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        for (patch, expected) in [
            (r#"{"name":"OTHER"}"#, 409),
            (r#"{"name":"DEVICE"}"#, 409),
            (r#"{"name":"bad name"}"#, 422),
            (r#"{"url":"invalid"}"#, 422),
            (r#"{"group":"bad group"}"#, 422),
            (r#"{"url":"127.0.0.1:8081"}"#, 409),
        ] {
            assert_eq!(
                admin_request(address, "PATCH", &path, patch, true, true)
                    .await
                    .0,
                expected,
                "{patch}"
            );
        }
        assert_eq!(
            admin_request(address, "PATCH", "/api/upstreams/9999", "{}", true, true)
                .await
                .0,
            404
        );
        assert_eq!(
            admin_request(address, "POST", "/api/upstreams/9999/test", "", true, true)
                .await
                .0,
            404
        );

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            &path,
            r#"{"group":null,"enabled":false}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(row["group"].is_null());
        assert_eq!(row["status"], "disabled");
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(hub.snapshot_named("external").await.is_empty());
        let (status, _, body) = admin_request(address, "PATCH", &path,
            r#"{"name":"renamed","group":"new-vendor","enabled":true,"url":"socks5h://alice:upstream-secret@127.0.0.1:9090"}"#, true, true).await;
        assert_eq!(status, 200, "{body}");
        assert!(!body.contains("upstream-secret"));
        let (status, _, body) = admin_request(address, "POST", &test_path, "", true, true).await;
        assert_eq!(status, 200, "{body}");
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(row["name"], "renamed");
        assert_eq!(row["status"], "healthy");
        assert_eq!(row["exit_ip"], "198.51.100.9");
        assert_eq!(row["group"], "new-vendor");
        assert_eq!(row["scheme"], "socks5h");
        assert_eq!(row["username"], "alice");
        assert_eq!(row["has_auth"], true);
        assert_eq!(row["bytes"], 0);
        assert_eq!(row["dials"], 0);
        assert!(row.get("password").is_none());

        let (status, _, body) = admin_request(address, "GET", "/api/pool", "", true, false).await;
        assert_eq!(status, 200, "{body}");
        let pool: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = pool["exits"].as_array().unwrap();
        let device = rows.iter().find(|row| row["kind"] == "device").unwrap();
        assert_eq!(device["status"], "degraded");
        assert_eq!(device["pubkey"], "device-key");
        let external = rows.iter().find(|row| row["name"] == "renamed").unwrap();
        assert_eq!(external["status"], "online");
        assert_eq!(external["endpoint"], "socks5h://127.0.0.1:9090");
        assert!(external["version"].is_null());
        assert!(external["since"].is_null());
        assert!(!body.contains("upstream-secret"));
        let (status, _, body) =
            admin_request(address, "GET", "/api/upstreams", "", true, false).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["upstreams"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(!body.contains("upstream-secret"));
        let (status, _, nodes_body) =
            admin_request(address, "GET", "/api/nodes", "", true, false).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&nodes_body)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let (status, _, metrics) = admin_request(address, "GET", "/metrics", "", true, false).await;
        assert_eq!(status, 200);
        assert!(metrics.contains("warren_nodes"));
        assert!(!nodes_body.contains("upstream-secret"));
        assert!(!metrics.contains("upstream-secret"));
        let (status, _, logs) = admin_request(address, "GET", "/api/logs", "", true, false).await;
        assert_eq!(status, 200);
        assert!(!logs.contains("upstream-secret"));

        for (query, expected) in [
            ("", 1),
            ("?kind=device", 1),
            ("?kind=external", 2),
            ("?kind=all", 3),
        ] {
            let (status, _, body) = admin_request(
                address,
                "GET",
                &format!("/api/proxies{query}"),
                "",
                true,
                false,
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len(),
                expected,
                "{query}"
            );
        }
        let (status, headers, body) = admin_request(
            address,
            "GET",
            "/api/proxies?kind=all&format=txt",
            "",
            true,
            false,
        )
        .await;
        assert_eq!(status, 200);
        assert!(headers
            .to_ascii_lowercase()
            .contains("content-type: text/plain"));
        assert_eq!(body.lines().count(), 3);
        assert!(body.contains("http://u+renamed:p@127.0.0.1:18080"));
        assert_eq!(
            admin_request(address, "GET", "/api/proxies?kind=invalid", "", true, false)
                .await
                .0,
            400
        );

        let before = calls.load(Ordering::Relaxed);
        let (_, _, body) =
            admin_request(address, "POST", "/api/upstreams/test", "", true, true).await;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["started"],
            2
        );
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::Relaxed), before + 2);
        for _ in 0..3 {
            hub.record_probe(other, Err("offline fixture".into())).await;
        }
        let (status, _, body) =
            admin_request(address, "POST", "/api/upstreams/prune", "", true, true).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["removed"],
            1
        );
        assert!(store.get_upstream(other).unwrap().is_none());
        assert_eq!(
            admin_request(address, "DELETE", &path, "", true, true)
                .await
                .0,
            204
        );
        assert_eq!(
            admin_request(address, "DELETE", &path, "", true, true)
                .await
                .0,
            404
        );
        assert_eq!(
            admin_request(address, "DELETE", "/api/users/u", "", true, true)
                .await
                .0,
            204
        );
    }

    #[tokio::test]
    async fn upstream_import_validates_limits_redacts_and_deduplicates_by_identity() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        store
            .approve_node("key", "http-proxy-example-8080", true)
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let hub = test_hub(
            store.clone(),
            Arc::new(move |_| {
                hook_calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Ok(ProbeOk::default()) })
            }),
        );
        let address = start_admin(hub).await;
        for (body, expected) in [
            (serde_json::json!({"text":"x".repeat(256 * 1024 + 1)}), 413),
            (serde_json::json!({"text":"\n".repeat(2001)}), 413),
            (
                serde_json::json!({"text":"proxy.example:8080", "group":"bad group"}),
                422,
            ),
            (
                serde_json::json!({"text":"proxy.example:8080", "default_scheme":"invalid"}),
                422,
            ),
        ] {
            let (status, _, response) = admin_request(
                address,
                "POST",
                "/api/upstreams/import",
                &body.to_string(),
                true,
                true,
            )
            .await;
            assert_eq!(status, expected, "{response}");
        }
        let text = "# comment\r\nhttp://proxy.example:8080\r\nhttp://alice:first-secret@PROXY.example:8080\r\nhttp://alice:changed-secret@proxy.example:8080\r\nnot-a-proxy\r\n";
        for dry_run in [true, false] {
            let request = serde_json::json!({"text":text, "group":"vendor", "dry_run":dry_run});
            let (status, _, body) = admin_request(
                address,
                "POST",
                "/api/upstreams/import",
                &request.to_string(),
                true,
                true,
            )
            .await;
            assert_eq!(status, 200, "{body}");
            assert!(!body.contains("first-secret") && !body.contains("changed-secret"));
            let response: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(response["errors"], 1);
            assert_eq!(response["duplicates"], 1);
            assert_eq!(response["imported"], if dry_run { 0 } else { 2 });
            assert_eq!(response["results"][0]["line"], 2);
            assert_eq!(response["results"][0]["name"], "http-proxy-example-8080-2");
            assert_eq!(response["results"][1]["name"], "http-PROXY-example-8080-3");
            if dry_run {
                assert_eq!(calls.load(Ordering::Relaxed), 0);
                assert!(store.list_upstreams().unwrap().is_empty());
            }
        }
        let rows = store.list_upstreams().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].spec.password.as_deref(), Some("first-secret"));
        let (_, _, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            &serde_json::json!({"text": text}).to_string(),
            true,
            true,
        )
        .await;
        let response: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(response["imported"], 0);
        assert_eq!(response["duplicates"], 3);
    }

    #[tokio::test]
    async fn upstream_route_test_honors_pins_sticky_failover_and_open_user_selectors() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let dead = add_test_upstream(&store, "dead", 8080);
        let live = add_test_upstream(&store, "live", 8081);
        let hub = test_hub(
            store.clone(),
            Arc::new(|spec| {
                Box::pin(async move {
                    if spec.port == 8080 {
                        Err("fixture offline".into())
                    } else {
                        Ok(ProbeOk {
                            exit_ip: Some("198.51.100.9".into()),
                            country: Some("US".into()),
                            latency_ms: Some(7),
                            ..ProbeOk::default()
                        })
                    }
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        for id in [dead, live] {
            hub.record_probe(
                id,
                Ok(ProbeOk {
                    country: Some("US".into()),
                    ..ProbeOk::default()
                }),
            )
            .await;
        }
        hub.set_session("sticky", "dead").await;
        let address = start_admin(hub.clone()).await;
        for (username, expected_ok, expected_exit) in [
            ("u+dead", false, "dead"),
            ("u-session-sticky", false, "dead"),
            ("u", true, "live"),
            ("u-type-external", true, "live"),
            ("u-group-VENDOR", true, "live"),
            ("u-region-us", true, "live"),
            ("u-session-sticky", true, "live"),
        ] {
            let (status, _, body) = admin_request(
                address,
                "POST",
                "/api/test-route",
                &serde_json::json!({"username": username}).to_string(),
                true,
                true,
            )
            .await;
            assert_eq!(status, 200, "{body}");
            let response: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(response["ok"], expected_ok, "{username}: {body}");
            assert_eq!(response["exit_name"], expected_exit, "{username}: {body}");
            assert_eq!(response["exit_kind"], "external");
        }
        assert_eq!(hub.session_node("sticky").await.as_deref(), Some("live"));
        let (_, _, body) = admin_request(
            address,
            "POST",
            "/api/test-route",
            r#"{"username":"u-type-device"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["ok"],
            false
        );
        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/test-route",
            r#"{"username":"unknown+live"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let unknown: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(unknown["ok"], false, "{body}");
        assert_eq!(unknown["error"], "unknown proxy user", "{body}");
        assert!(unknown["exit_ip"].is_null());
        assert!(unknown["exit_name"].is_null());
        assert!(unknown["exit_kind"].is_null());
        assert_eq!(
            admin_request(
                address,
                "POST",
                "/api/test-route",
                r#"{"username":"u+live"}"#,
                false,
                true
            )
            .await
            .0,
            401
        );
        assert_eq!(
            admin_request(
                address,
                "POST",
                "/api/test-route",
                r#"{"username":"u+live"}"#,
                true,
                true
            )
            .await
            .0,
            200
        );
        let runtime = hub.upstreams.lock().await[&live].clone();
        assert_eq!(runtime.dial_total.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.bytes.load(Ordering::Relaxed), 0);
    }

    pub(super) fn add_test_upstream(store: &crate::store::Store, name: &str, port: u16) -> i64 {
        let spec = crate::upstream::parse_line(
            &format!("127.0.0.1:{port}"),
            crate::upstream::Scheme::Http,
        )
        .unwrap();
        let crate::store::AddUpstream::Inserted(id) =
            store.add_upstream(name, &spec, Some("vendor")).unwrap()
        else {
            panic!("expected a new upstream");
        };
        id
    }

    #[tokio::test]
    async fn upstream_probe_health_transitions_and_geo_cache() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "probe", 8080);
        let dead_import = add_test_upstream(&store, "dead-import", 8081);
        let geo_calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = geo_calls.clone();
        let mut hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        Arc::get_mut(&mut hub).unwrap().geo_lookup = Arc::new(move |ip| {
            hook_calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                (ip == "198.51.100.9")
                    .then(|| (Some("United States".into()), Some("New York".into())))
            })
        });
        hub.reload_upstreams().await.unwrap();
        let runtime = hub.upstreams.lock().await[&id].clone();
        let dead_runtime = hub.upstreams.lock().await[&dead_import].clone();
        assert_eq!(*runtime.status.lock().unwrap(), "pending");
        assert!(hub.snapshot().await.is_empty());
        assert_eq!(hub.snapshot_named("PROBE").await.len(), 1);

        // A `pending` upstream has never been healthy, so a single failed probe
        // marks it `down` immediately (letting Prune remove dead imports).
        hub.record_probe(dead_import, Err("connection refused".into()))
            .await;
        assert_eq!(*dead_runtime.status.lock().unwrap(), "down");
        assert_eq!(dead_runtime.probe_fails.load(Ordering::Relaxed), 1);

        // The hub's own lack of files says nothing about a proxy.
        hub.record_probe(id, Err(crate::upstream::FULL.into()))
            .await;
        assert_eq!(*runtime.status.lock().unwrap(), "pending");
        assert_eq!(runtime.probe_fails.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.next_probe_at.load(Ordering::Relaxed), 0);
        let address = start_admin(hub.clone()).await;
        let (status, _, body) =
            admin_request(address, "POST", "/api/upstreams/prune", "", true, true).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["removed"],
            1
        );
        assert!(store.get_upstream(dead_import).unwrap().is_none());

        let probe = ProbeOk {
            exit_ip: Some("198.51.100.9".into()),
            latency_ms: Some(12),
            ..ProbeOk::default()
        };
        hub.record_probe(id, Ok(probe.clone())).await;
        assert_eq!(*runtime.status.lock().unwrap(), "healthy");
        for country in ["united states", "US", "usa"] {
            assert_eq!(hub.snapshot_region(country).await.len(), 1, "{country}");
        }
        assert!(hub.snapshot_region("UM").await.is_empty());
        assert_eq!(
            runtime.exit.lock().unwrap().city.as_deref(),
            Some("New York")
        );
        assert!((270..=330).contains(
            &(runtime.next_probe_at.load(Ordering::Relaxed)
                - runtime.last_checked.load(Ordering::Relaxed))
        ));

        runtime.fails.store(3, Ordering::Relaxed);
        runtime.last_fail.store(unix_now(), Ordering::Relaxed);
        hub.record_probe(id, Ok(probe.clone())).await;
        assert_eq!(*runtime.status.lock().unwrap(), "degraded");
        assert_eq!(hub.snapshot_group("VENDOR").await.len(), 1);
        runtime
            .last_fail
            .store(unix_now() - HEALTH_WINDOW_SECS - 1, Ordering::Relaxed);
        assert_eq!(super::upstream_routing_status(&runtime), "healthy");
        assert_eq!(
            geo_calls.load(Ordering::Relaxed),
            1,
            "repeat exit IP should reuse geo"
        );

        for (failures, retry_seconds) in [(1, 300), (2, 600), (3, 1200), (4, 1800), (5, 1800)] {
            hub.record_probe(id, Err("fixture failure".into())).await;
            assert_eq!(runtime.probe_fails.load(Ordering::Relaxed), failures);
            assert_eq!(
                runtime.next_probe_at.load(Ordering::Relaxed)
                    - runtime.last_checked.load(Ordering::Relaxed),
                retry_seconds
            );
            assert_eq!(
                *runtime.status.lock().unwrap(),
                if failures < 3 { "healthy" } else { "down" }
            );
        }
        assert!(hub.snapshot().await.is_empty());
        assert_eq!(
            hub.snapshot_named("probe").await.len(),
            1,
            "down exits remain pinnable"
        );
        hub.record_probe(id, Ok(probe)).await;
        assert_eq!(*runtime.status.lock().unwrap(), "healthy");
        assert_eq!(runtime.probe_fails.load(Ordering::Relaxed), 0);
        assert!(runtime.last_error.lock().unwrap().is_none());

        for _ in 0..2 {
            hub.record_probe(
                id,
                Ok(ProbeOk {
                    exit_ip: Some("203.0.113.2".into()),
                    ..ProbeOk::default()
                }),
            )
            .await;
        }
        assert_eq!(
            geo_calls.load(Ordering::Relaxed),
            2,
            "geo misses should also be cached"
        );
        assert_eq!(runtime.dial_total.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.bytes.load(Ordering::Relaxed), 0);
        assert!(
            hub.user_bytes.lock().await.is_empty(),
            "probes must not meter user traffic"
        );
    }

    #[tokio::test]
    async fn upstream_probes_obey_global_limit_force_tests_and_release_cancelled_slots() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let ids: Vec<_> = (0..12)
            .map(|index| add_test_upstream(&store, &format!("probe-{index}"), 8000 + index))
            .collect();
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let hook_gate = gate.clone();
        let hub = test_hub(
            store,
            Arc::new(move |_| {
                let gate = hook_gate.clone();
                let calls = hook_calls.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    gate.acquire().await.unwrap().forget();
                    Ok(ProbeOk::default())
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        assert_eq!(hub.probe_due().await, 12);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            calls.load(Ordering::Relaxed),
            8,
            "at most eight probes may run"
        );
        assert_eq!(
            hub.start_probes(true).await,
            0,
            "already queued probes should not duplicate"
        );
        gate.add_permits(12);
        for _ in 0..30 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::Relaxed), 12);
        assert_eq!(
            hub.probe_due().await,
            0,
            "healthy probes should honor their schedule"
        );
        assert_eq!(
            hub.start_probes(true).await,
            12,
            "manual test must bypass the schedule"
        );
        gate.add_permits(12);
        for _ in 0..30 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::Relaxed), 24);
        assert_eq!(hub.probe_slots.available_permits(), 8);

        let runtime = hub.upstreams.lock().await[&ids[0]].clone();
        let task_hub = hub.clone();
        let task_runtime = runtime.clone();
        let task = tokio::spawn(async move { task_hub.probe_one(&task_runtime).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hub.probe_slots.available_permits(), 7);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(hub.probe_slots.available_permits(), 8);
        assert!(
            runtime.probe_lock.try_lock().is_ok(),
            "cancellation should release the per-exit lock"
        );
    }

    #[tokio::test]
    async fn upstream_default_probe_tunnels_to_ip_service_and_validates_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"CONNECT api.ipify.org:80 HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            head.clear();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            assert_eq!(
                head,
                b"GET /?format=text HTTP/1.0\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(b"HTTP/1.0 200 OK\r\n\r\n198.51.100.9\n")
                .await
                .unwrap();
        });
        let spec = crate::upstream::parse_line(&address.to_string(), crate::upstream::Scheme::Http)
            .unwrap();
        let target = super::ProbeTarget::parse("http://api.ipify.org/?format=text").unwrap();
        let result = super::probe_upstream(spec, target.clone()).await.unwrap();
        assert_eq!(result.exit_ip.as_deref(), Some("198.51.100.9"));
        assert!(result.latency_ms.is_some());
        fixture.await.unwrap();

        for (response, expected) in [
            (
                b"HTTP/1.0 503 Unavailable\r\n\r\n198.51.100.9".to_vec(),
                "probe returned HTTP 503",
            ),
            (
                b"HTTP/1.0 200 OK\r\n\r\nnot-an-ip".to_vec(),
                "invalid exit IP in probe response",
            ),
            (vec![b'x'; 4097], "probe response too large"),
            (
                b"missing HTTP headers".to_vec(),
                "invalid probe HTTP response",
            ),
        ] {
            let (client, mut server) = tokio::io::duplex(8192);
            let fixture = tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(server.read_u8().await.unwrap());
                }
                server.write_all(&response).await.unwrap();
            });
            assert_eq!(
                super::probe_stream(client, &target).await.unwrap_err(),
                expected
            );
            fixture.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_probe_stream_and_geo_have_bounded_io() {
        let (client, _server) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        assert_eq!(
            super::probe_stream(
                client,
                &super::ProbeTarget::parse("http://api.ipify.org/").unwrap(),
            )
            .await
            .unwrap_err(),
            "probe response timed out"
        );
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(3));
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "slow-geo", 8080);
        let mut hub = test_hub(
            store,
            Arc::new(|_| {
                Box::pin(async {
                    Ok(ProbeOk {
                        exit_ip: Some("198.51.100.9".into()),
                        ..ProbeOk::default()
                    })
                })
            }),
        );
        Arc::get_mut(&mut hub).unwrap().geo_lookup = Arc::new(|_| Box::pin(std::future::pending()));
        hub.reload_upstreams().await.unwrap();
        let runtime = hub.upstreams.lock().await[&id].clone();
        let started = tokio::time::Instant::now();
        assert!(hub.probe_one(&runtime).await.is_ok());
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(2));
        assert_eq!(
            *runtime.status.lock().unwrap(),
            "healthy",
            "geo failure must not mark the upstream down"
        );
    }

    /// A hub that starts with the proxies in `store`, all of which leave from
    /// 198.51.100.1. Where that is, takes a minute to find out: `land`.
    async fn restarted_hub(store: &Arc<crate::store::Store>, land: &'static str) -> Arc<Hub> {
        let mut hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        Arc::get_mut(&mut hub).unwrap().geo_lookup = Arc::new(move |_| {
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                Some((Some(land.into()), None))
            })
        });
        hub.reload_upstreams().await.unwrap();
        hub
    }

    fn passed() -> Result<ProbeOk, String> {
        Ok(ProbeOk {
            exit_ip: Some("198.51.100.1".into()),
            ..ProbeOk::default()
        })
    }

    #[tokio::test(start_paused = true)]
    async fn proxies_that_worked_are_used_right_after_a_restart() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let names = [
            "works",
            "dead",
            "unchecked",
            "edited",
            "off",
            "old",
            "future",
        ];
        let ids: Vec<_> = (0..names.len())
            .map(|i| add_test_upstream(&store, names[i], 8080 + i as u16))
            .collect();
        let hub = restarted_hub(&store, "Oldland").await;
        for (i, name) in names.iter().enumerate() {
            match *name {
                "unchecked" => {}
                "dead" => hub.record_probe(ids[i], Err("refused".into())).await,
                _ => hub.record_probe(ids[i], passed()).await,
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(61)).await;
        let mut saved = HashMap::new();
        hub.save_checks(&mut saved, true).await.unwrap();
        assert_eq!(saved, store.upstream_checks().unwrap());
        assert_eq!(saved.len(), 5);
        let spec = crate::upstream::parse_line("127.0.0.1:9", crate::upstream::Scheme::Http);
        let edits = [
            (ids[3], Some(spec.unwrap()), None),
            (ids[4], None, Some(false)),
        ];
        for (id, spec, enabled) in &edits {
            let update = crate::store::UpstreamUpdate {
                spec: spec.as_ref(),
                enabled: *enabled,
                ..Default::default()
            };
            assert!(store.update_upstream(*id, update).unwrap());
        }
        for (id, age) in [(ids[5], super::RECENT_CHECK + 1), (ids[6], -60)] {
            let row = store.get_upstream(id).unwrap().unwrap();
            let mut check = saved[&id].clone();
            check.checked = unix_now() - age;
            store.save_upstream_checks(&[(row, Some(check))]).unwrap();
        }

        let hub = restarted_hub(&store, "Newland").await;
        assert!(hub.snapshot().await.is_empty());
        hub.recall_checks().await.unwrap();
        let used =
            |exits: Vec<super::ExitSnap>| exits.into_iter().map(|e| e.name).collect::<Vec<_>>();
        assert_eq!(used(hub.snapshot().await), ["works"]);
        assert_eq!(used(hub.snapshot_region("oldland").await), ["works"]);
        // A check follows. The country is asked for again as well, and kept until
        // there is an answer.
        hub.record_probe(ids[0], passed()).await;
        assert_eq!(used(hub.snapshot_region("oldland").await), ["works"]);
        tokio::time::sleep(std::time::Duration::from_secs(61)).await;
        assert!(hub.snapshot_region("oldland").await.is_empty());
        assert_eq!(used(hub.snapshot_region("newland").await), ["works"]);
        // From now on it takes three failures again. Until then the note about the
        // last check it passed stays as it is.
        hub.save_checks(&mut saved, true).await.unwrap();
        let note = store.upstream_checks().unwrap()[&ids[0]].clone();
        assert_eq!(note.country.as_deref(), Some("Newland"));
        let runtime = hub.upstreams.lock().await[&ids[0]].clone();
        for left in [1, 1, 0] {
            hub.record_probe(ids[0], Err("refused".into())).await;
            assert_eq!(hub.snapshot().await.len(), left);
            if left == 1 {
                let later = unix_now() + 2 * super::CHECK_NOTE_AGE;
                runtime.last_checked.store(later, Ordering::Relaxed);
                hub.save_checks(&mut saved, true).await.unwrap();
                assert_eq!(store.upstream_checks().unwrap()[&ids[0]], note);
            }
        }

        // One that no longer passes is not in use after the next start.
        hub.save_checks(&mut saved, true).await.unwrap();
        assert!(store.upstream_checks().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_proxy_that_worked_before_the_start_and_fails_now_is_down() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "exit", 8080);
        let hub = restarted_hub(&store, "Land").await;
        hub.record_probe(id, passed()).await;
        hub.save_checks(&mut HashMap::new(), false).await.unwrap();
        let hub = restarted_hub(&store, "Land").await;
        hub.recall_checks().await.unwrap();
        assert_eq!(hub.snapshot().await.len(), 1);
        hub.record_probe(id, Err("refused".into())).await;
        assert!(hub.snapshot().await.is_empty());
    }

    /// Try to connect through the only exit there is.
    async fn dial_the_exit(hub: &Hub) -> bool {
        let exit = hub.snapshot().await.remove(0);
        let wait = std::time::Duration::from_secs(15);
        let connected = hub.dial_exit(&exit, "shop.test", 443, wait).await.is_ok();
        let reason = (!connected).then_some("no answer");
        hub.record_exit_dial(&exit, connected, reason).await;
        connected
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_that_died_during_the_restart_costs_one_short_wait() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "exit", port);
        let hub = restarted_hub(&store, "Land").await;
        for (latency, wait) in [(200, 3), (2500, 5), (9000, 10)] {
            hub.record_probe(id, passed()).await;
            let runtime = hub.upstreams.lock().await[&id].clone();
            runtime.exit.lock().unwrap().latency_ms = Some(latency);
            hub.save_checks(&mut HashMap::new(), false).await.unwrap();
            let hub = restarted_hub(&store, "Land").await;
            hub.recall_checks().await.unwrap();
            let started = tokio::time::Instant::now();
            assert!(!dial_the_exit(&hub).await);
            assert_eq!(started.elapsed().as_secs(), wait);
            // Nobody else has to find out.
            assert!(hub.snapshot().await.is_empty());
            // Once it has passed a check it's one like the others.
            hub.record_probe(id, passed()).await;
            let started = tokio::time::Instant::now();
            assert!(!dial_the_exit(&hub).await);
            assert_eq!(started.elapsed().as_secs(), 10);
            assert_eq!(hub.snapshot().await.len(), 1);
        }
    }

    #[tokio::test]
    async fn checks_are_written_only_when_they_say_something_new() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "exit", 8080);
        let hub = restarted_hub(&store, "Land").await;
        let runtime = hub.upstreams.lock().await[&id].clone();
        let mut saved = HashMap::new();
        hub.record_probe(id, passed()).await;
        let seen = [
            (0, false, true),
            (300, true, false),
            (900, false, false),
            (900, true, true),
        ];
        for (later, changes, written) in seen {
            hub.record_probe(id, passed()).await;
            let checked = unix_now() + later;
            runtime.last_checked.store(checked, Ordering::Relaxed);
            hub.save_checks(&mut saved, changes).await.unwrap();
            let note = &store.upstream_checks().unwrap()[&id];
            assert_eq!(note.checked == checked, written, "{later}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_exit_is_used_at_once_and_for_its_country_once_that_is_known() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "exit", 8080);
        let mut hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        // The service needs a minute.
        Arc::get_mut(&mut hub).unwrap().geo_lookup = Arc::new(move |ip| {
            count.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                Some((Some(format!("Land {ip}")), Some("City".into())))
            })
        });
        hub.reload_upstreams().await.unwrap();
        let checked = |ip: &str| {
            Ok(ProbeOk {
                exit_ip: Some(ip.into()),
                ..ProbeOk::default()
            })
        };
        hub.record_probe(id, checked("198.51.100.1")).await;
        assert_eq!(hub.snapshot().await.len(), 1);
        assert!(hub.snapshot_region("Land 198.51.100.1").await.is_empty());
        tokio::time::sleep(std::time::Duration::from_secs(61)).await;
        assert_eq!(hub.snapshot_region("Land 198.51.100.1").await.len(), 1);
        // It leaves from elsewhere now, and before that is known, from elsewhere again.
        for ip in ["198.51.100.2", "198.51.100.3"] {
            hub.record_probe(id, checked(ip)).await;
            assert!(hub.snapshot_region("Land 198.51.100.1").await.is_empty());
        }
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        assert!(hub.snapshot_region("Land 198.51.100.2").await.is_empty());
        assert_eq!(hub.snapshot_region("Land 198.51.100.3").await.len(), 1);
        // Back at the first one, which is known.
        let before = asked.load(Ordering::Relaxed);
        hub.record_probe(id, checked("198.51.100.1")).await;
        assert_eq!(hub.snapshot_region("Land 198.51.100.1").await.len(), 1);
        assert_eq!(asked.load(Ordering::Relaxed), before);
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_probe_timeout_updates_health_and_bounds_queue_wait() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "timeout", 8080);
        let hub = test_hub(store, Arc::new(|_| Box::pin(std::future::pending())));
        hub.reload_upstreams().await.unwrap();
        let runtime = hub.upstreams.lock().await[&id].clone();
        for _ in 0..3 {
            let started = tokio::time::Instant::now();
            assert_eq!(
                hub.probe_one(&runtime).await.unwrap_err(),
                "probe timed out"
            );
            assert_eq!(started.elapsed(), std::time::Duration::from_secs(15));
        }
        assert_eq!(*runtime.status.lock().unwrap(), "down");
        assert_eq!(runtime.probe_fails.load(Ordering::Relaxed), 3);
        assert_eq!(hub.probe_slots.available_permits(), 8);
        let _held_lock = runtime.probe_lock.lock().await;
        let started = tokio::time::Instant::now();
        assert_eq!(
            hub.probe_one(&runtime).await.unwrap_err(),
            "probe timed out"
        );
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(15));
        assert_eq!(
            runtime.probe_fails.load(Ordering::Relaxed),
            3,
            "waiting on another probe is not a failed network probe"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dead_proxies_do_not_hold_up_the_checks_of_the_others() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        for i in 0..200 {
            add_test_upstream(&store, &format!("exit-{i}"), 8000 + i);
        }
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let (now, max) = (running.clone(), most.clone());
        // Every other one never answers.
        let hub = test_hub(
            store,
            Arc::new(move |spec| {
                let (now, max) = (now.clone(), max.clone());
                Box::pin(async move {
                    max.fetch_max(now.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
                    let answer = if spec.port % 2 == 0 { 1 } else { 13 };
                    tokio::time::sleep(std::time::Duration::from_secs(answer)).await;
                    now.fetch_sub(1, Ordering::Relaxed);
                    if answer == 1 {
                        Ok(ProbeOk::default())
                    } else {
                        Err("timed out".into())
                    }
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        hub.probe_due().await;
        // Eight at a time without exception, this would take 175 s.
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert_eq!(hub.snapshot().await.len(), 100);
        assert_eq!(running.load(Ordering::Relaxed), 0);
        let most = most.load(Ordering::Relaxed);
        assert!((16..=68).contains(&most), "{most}");
        assert_eq!(hub.probe_slots.available_permits(), 8);
    }

    #[tokio::test]
    async fn upstream_probe_discards_results_after_edit_disable_or_delete() {
        use crate::store::UpstreamUpdate;
        for mutation in ["edit", "disable", "delete"] {
            let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
            store.add_user("u", "p").unwrap();
            let id = add_test_upstream(&store, "edited", 8080);
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let hook_gate = gate.clone();
            let hub = test_hub(
                store.clone(),
                Arc::new(move |_| {
                    let gate = hook_gate.clone();
                    Box::pin(async move {
                        gate.acquire().await.unwrap().forget();
                        Ok(ProbeOk {
                            exit_ip: Some("198.51.100.9".into()),
                            ..ProbeOk::default()
                        })
                    })
                }),
            );
            hub.reload_upstreams().await.unwrap();
            let runtime = hub.upstreams.lock().await[&id].clone();
            let task_hub = hub.clone();
            let task_runtime = runtime.clone();
            let task = tokio::spawn(async move { task_hub.probe_one(&task_runtime).await });
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(hub.probe_slots.available_permits(), 7);
            match mutation {
                "edit" => {
                    let spec = crate::upstream::parse_line(
                        "127.0.0.1:9090",
                        crate::upstream::Scheme::Http,
                    )
                    .unwrap();
                    store
                        .update_upstream(
                            id,
                            UpstreamUpdate {
                                spec: Some(&spec),
                                ..UpstreamUpdate::default()
                            },
                        )
                        .unwrap();
                }
                "disable" => {
                    store
                        .update_upstream(
                            id,
                            UpstreamUpdate {
                                enabled: Some(false),
                                ..UpstreamUpdate::default()
                            },
                        )
                        .unwrap();
                }
                _ => {
                    store.delete_upstream(id).unwrap();
                }
            }
            hub.reload_upstreams().await.unwrap();
            gate.add_permits(1);
            task.await.unwrap().unwrap();
            assert_eq!(runtime.last_checked.load(Ordering::Relaxed), 0);
            assert!(runtime.exit.lock().unwrap().exit_ip.is_none());
            assert_eq!(
                *runtime.status.lock().unwrap(),
                if mutation == "disable" {
                    "disabled"
                } else {
                    "pending"
                }
            );
            if mutation == "delete" {
                assert!(hub.upstreams.lock().await.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn upstream_store_errors_require_proxy_auth() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let directory =
            std::env::temp_dir().join(format!("warren-fail-closed-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("warren.db");
        let store = Arc::new(crate::store::Store::open(path.to_str().unwrap()).unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "external", 8080);
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();
        hub.record_probe(id, Ok(ProbeOk::default())).await;
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TABLE proxy_users")
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            super::handle_client(stream, hub).await.unwrap();
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 407"), "{response}");
        task.await.unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_exit_failover_respects_one_thirty_second_route_budget() {
        let hub = test_hub(
            Arc::new(crate::store::Store::open(":memory:").unwrap()),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let mut receivers = Vec::new();
        for index in 0..4 {
            let (tx, rx) = mpsc::unbounded_channel();
            receivers.push(rx);
            let mut node = entry(&format!("stalled-{index}"), index as u64 + 1);
            node.name = format!("stalled-{index}");
            node.tx = tx;
            hub.add_node(node).await;
        }
        let mut exits = hub.snapshot().await;
        hub.rank_exits(&mut exits, "example.com");
        let started = tokio::time::Instant::now();
        let deadline = started + super::ROUTE_DIAL_BUDGET;
        for exit in exits {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            assert!(hub
                .dial_exit(
                    &exit,
                    "example.com",
                    443,
                    remaining.min(std::time::Duration::from_secs(15))
                )
                .await
                .is_err());
        }
        assert_eq!(started.elapsed(), super::ROUTE_DIAL_BUDGET);
        assert!(hub.pending.lock().await.is_empty());
        drop(receivers);
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_route_device_send_failure_and_timeout_remove_pending_dials() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.add_node(entry("offline-device", 1)).await;
        let exit = hub.snapshot_named("N").await.pop().unwrap();
        assert!(hub
            .dial_exit(
                &exit,
                "api.ipify.org",
                80,
                std::time::Duration::from_secs(10)
            )
            .await
            .is_err());
        assert!(hub.pending.lock().await.is_empty());
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut node = entry("stalled-device", 2);
        node.name = "stalled".into();
        node.tx = tx;
        hub.add_node(node).await;
        let exit = hub.snapshot_named("stalled").await.pop().unwrap();
        let started = tokio::time::Instant::now();
        assert!(hub
            .dial_exit(
                &exit,
                "api.ipify.org",
                80,
                std::time::Duration::from_secs(10)
            )
            .await
            .is_err());
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(10));
        assert!(hub.pending.lock().await.is_empty());
    }

    #[test]
    fn probe_target_accepts_plain_http_and_rejects_other_schemes() {
        let target = ProbeTarget::parse("http://example.test:8080/check?format=text").unwrap();
        assert_eq!(target.host, "example.test");
        assert_eq!(target.port, 8080);
        assert_eq!(target.authority, "example.test:8080");
        assert_eq!(target.path, "/check?format=text");
        for invalid in [
            "https://example.test/",
            "example.test",
            "http:///path",
            "http://user:pass@example.test/",
        ] {
            assert!(ProbeTarget::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn no_code_or_command_is_shown_while_the_address_may_still_come() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        store.add_token("tok", "laptop").unwrap();
        let mut hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let (told, public_ip) = watch::channel(PublicIp::Asked);
        let inner = Arc::get_mut(&mut hub).unwrap();
        (inner.public_ip, inner.node_port) = (public_ip, 7000);
        let address = start_admin(hub.clone()).await;
        let ask = |path: &'static str| async move {
            let (status, _, body) = admin_request(address, "GET", path, "", true, false).await;
            assert_eq!(status, 200);
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        };

        // The page itself is there at once. What it asks for waits.
        let (status, _, _) = admin_request(address, "GET", "/", "", true, false).await;
        assert_eq!(status, 200);
        let mut info = tokio::spawn(ask("/api/info"));
        let mut tokens = tokio::spawn(ask("/api/tokens"));
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            assert!(!info.is_finished() && !tokens.is_finished());
        }

        // It takes too long: no code, and no address.
        told.send_replace(PublicIp::Unknown);
        let info = (&mut info).await.unwrap();
        assert!(info["node_addr"].is_null() && info["proxy_addr"].is_null());
        assert!(info["join_code"].is_null() && info["addr_inferred"] == false);
        assert!((&mut tokens).await.unwrap()[0]["join_code"].is_null());

        // It arrives later, and is right from then on.
        for (ip, node, proxy) in [
            ("198.51.100.7", "198.51.100.7:7000", "198.51.100.7:18080"),
            ("2001:db8::7", "[2001:db8::7]:7000", "[2001:db8::7]:18080"),
        ] {
            told.send_replace(PublicIp::Is(ip.parse().unwrap()));
            let info = ask("/api/info").await;
            assert_eq!(info["node_addr"], node);
            assert_eq!(info["proxy_addr"], proxy);
            assert_eq!(info["addr_inferred"], true);
            let tokens = ask("/api/tokens").await;
            for (code, token) in [
                (&info["join_code"], None),
                (&tokens[0]["join_code"], Some("tok")),
            ] {
                let join = crate::joincode::decode(code.as_str().unwrap()).unwrap();
                assert_eq!(join.hub, node);
                assert_eq!(join.token.as_deref(), token);
            }
        }
    }

    #[test]
    fn proxy_urls_use_public_or_actual_bound_address() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        let mut hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let hub = Arc::get_mut(&mut hub).unwrap();
        for (bind, expected) in [
            ("0.0.0.0:12345", "127.0.0.1:12345"),
            ("[::]:23456", "127.0.0.1:23456"),
            ("192.0.2.1:34567", "192.0.2.1:34567"),
            ("[::1]:45678", "[::1]:45678"),
        ] {
            hub.proxy_bind_addr = bind.parse().unwrap();
            assert_eq!(super::proxy_address(hub).as_deref(), Some(expected));
        }
        hub.public_proxy_addr = Some("proxy.example:56789".into());
        assert_eq!(
            super::proxy_address(hub).as_deref(),
            Some("proxy.example:56789")
        );
    }

    #[test]
    fn final_user_cannot_be_deleted_while_upstreams_exist() {
        let store = crate::store::Store::open(":memory:").unwrap();
        store.add_user("u", "p").unwrap();
        let spec =
            crate::upstream::parse_line("127.0.0.1:8080", crate::upstream::Scheme::Http).unwrap();
        store.add_upstream("test", &spec, None).unwrap();
        assert!(store.delete_user("u").is_err());
        assert!(store.check_user("u", "p").unwrap());
    }

    #[tokio::test]
    async fn reload_upstreams_serializes_against_concurrent_delete() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let keep = add_test_upstream(&store, "keep", 8080);
        let doomed = add_test_upstream(&store, "doomed", 8081);
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();

        // Hold `upstreams` while a concurrent `reload_upstreams` starts. If
        // `reload_upstreams` read SQLite before acquiring the lock, it would
        // snapshot `doomed` and resurrect it after we delete it below.
        let guard = hub.upstreams.lock().await;
        let reload_hub = hub.clone();
        let reload_task = tokio::spawn(async move { reload_hub.reload_upstreams().await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        store.delete_upstream(doomed).unwrap();
        let added = add_test_upstream(&store, "added", 8082);
        drop(guard);

        reload_task.await.unwrap().unwrap();
        let map = hub.upstreams.lock().await;
        assert!(map.contains_key(&keep));
        assert!(
            !map.contains_key(&doomed),
            "stale reload must not resurrect a deleted upstream"
        );
        assert!(
            map.contains_key(&added),
            "reload must observe rows committed while waiting for the lock"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_added_by_another_program_is_checked_within_seconds() {
        let second = std::time::Duration::from_secs(1);
        let dir = std::env::temp_dir().join(format!("warren-follow-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("warren.db");
        let open = || crate::store::Store::open(path.to_str().unwrap()).unwrap();
        let (store, elsewhere) = (Arc::new(open()), open());
        store.add_user("u", "p").unwrap();
        let hub = test_hub(store, Arc::new(|_| Box::pin(async { Err("dead".into()) })));
        let follow = tokio::spawn(hub.clone().follow_database(true));
        tokio::time::sleep(second * 5).await;
        let known = |hub: Arc<Hub>, id: i64| async move {
            let current = hub.upstreams.lock().await;
            let status = |runtime: &Arc<super::UpstreamRuntime>| {
                let status = runtime.status.lock().unwrap();
                status.clone()
            };
            current.get(&id).map(status)
        };

        let id = add_test_upstream(&elsewhere, "added", 8080);
        tokio::time::sleep(second * 3).await;
        assert_eq!(known(hub.clone(), id).await.as_deref(), Some("down"));

        // Whoever writes all the time doesn't make the hub read all the time.
        let first = add_test_upstream(&elsewhere, "first", 9000);
        for port in 9001..9020 {
            tokio::time::sleep(second).await;
            add_test_upstream(&elsewhere, &format!("more-{port}"), port);
            assert_eq!(known(hub.clone(), first).await, None);
        }
        // But not for longer than before either.
        for port in 9020..9040 {
            tokio::time::sleep(second).await;
            add_test_upstream(&elsewhere, &format!("more-{port}"), port);
        }
        assert!(known(hub.clone(), first).await.is_some());

        assert!(elsewhere.delete_upstream(id).unwrap());
        tokio::time::sleep(second * 3).await;
        assert_eq!(known(hub.clone(), id).await, None);
        assert_eq!(hub.upstreams.lock().await.len(), 40);

        // What the hub writes itself is no news.
        let before = hub.store.writes_elsewhere().unwrap();
        hub.store.add_user("v", "p").unwrap();
        assert_eq!(hub.store.writes_elsewhere().unwrap(), before);
        elsewhere.add_user("w", "p").unwrap();
        assert_ne!(hub.store.writes_elsewhere().unwrap(), before);
        follow.abort();
        let _ = follow.await;
        // Windows deletes no file that is still open.
        drop((hub, elsewhere));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn prune_upstreams_serializes_against_concurrent_probe_recovery() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "recovering", 8080);
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();
        hub.record_probe(id, Err("initial failure".into())).await;
        let runtime = hub.upstreams.lock().await[&id].clone();
        assert_eq!(*runtime.status.lock().unwrap(), "down");

        let address = start_admin(hub.clone()).await;
        // Hold `upstreams` while `/api/upstreams/prune` arrives, flip the
        // runtime back to healthy (simulating an in-flight probe recovery that
        // won the lock first), then release. Prune must not delete it.
        let guard = hub.upstreams.lock().await;
        let prune_task = tokio::spawn(async move {
            admin_request(address, "POST", "/api/upstreams/prune", "", true, true).await
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        *runtime.status.lock().unwrap() = "healthy".to_string();
        drop(guard);

        let (status, _, body) = prune_task.await.unwrap();
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["removed"],
            0
        );
        assert!(store.get_upstream(id).unwrap().is_some());
        assert!(hub.upstreams.lock().await.contains_key(&id));
    }

    #[tokio::test]
    async fn queued_probe_skips_deleted_upstream_after_acquiring_slot() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let mut ids = Vec::new();
        for index in 0..10u16 {
            ids.push(add_test_upstream(
                &store,
                &format!("queued-{index}"),
                8100 + index,
            ));
        }
        let probed_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
        let seen_ports = probed_ports.clone();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let hook_gate = gate.clone();
        let hub = test_hub(
            store.clone(),
            Arc::new(move |spec| {
                let seen_ports = seen_ports.clone();
                let gate = hook_gate.clone();
                Box::pin(async move {
                    seen_ports.lock().unwrap().push(spec.port);
                    gate.acquire().await.unwrap().forget();
                    Ok(ProbeOk::default())
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        assert_eq!(hub.probe_due().await, 10);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(probed_ports.lock().unwrap().len(), 8);

        // Pick one of the two still-queued upstreams (not yet dialed), delete
        // it from SQLite and reload, then release the gate.
        let dialed: std::collections::HashSet<u16> =
            probed_ports.lock().unwrap().iter().copied().collect();
        let (deleted_id, deleted_port) = ids
            .iter()
            .enumerate()
            .find_map(|(idx, &id)| {
                let port = 8100 + idx as u16;
                (!dialed.contains(&port)).then_some((id, port))
            })
            .expect("two upstreams must still be queued");
        store.delete_upstream(deleted_id).unwrap();
        hub.reload_upstreams().await.unwrap();

        gate.add_permits(10);
        for _ in 0..40 {
            tokio::task::yield_now().await;
        }
        let ports = probed_ports.lock().unwrap();
        assert_eq!(ports.len(), 9, "deleted upstream must not be dialed");
        assert!(!ports.contains(&deleted_port));
    }

    #[tokio::test]
    async fn probe_one_is_not_starved_behind_bulk_import() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let mut ids = Vec::new();
        for index in 0..20u16 {
            ids.push(add_test_upstream(
                &store,
                &format!("bulk-{index}"),
                8200 + index,
            ));
        }
        let dialed_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
        let seen_ports = dialed_ports.clone();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let hook_gate = gate.clone();
        let target_port = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let hook_target = target_port.clone();
        let hub = test_hub(
            store.clone(),
            Arc::new(move |spec| {
                let seen_ports = seen_ports.clone();
                let gate = hook_gate.clone();
                let hook_target = hook_target.clone();
                Box::pin(async move {
                    seen_ports.lock().unwrap().push(spec.port);
                    if spec.port != hook_target.load(Ordering::Relaxed) {
                        gate.acquire().await.unwrap().forget();
                    }
                    Ok(ProbeOk {
                        exit_ip: Some("198.51.100.42".into()),
                        ..ProbeOk::default()
                    })
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        assert_eq!(hub.probe_due().await, 20);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(dialed_ports.lock().unwrap().len(), 8);

        // Choose a queued upstream that has not started dialing yet.
        let already_dialed: std::collections::HashSet<u16> =
            dialed_ports.lock().unwrap().iter().copied().collect();
        let (queued_id, queued_port) = ids
            .iter()
            .enumerate()
            .find_map(|(idx, &id)| {
                let port = 8200 + idx as u16;
                (!already_dialed.contains(&port)).then_some((id, port))
            })
            .expect("queued upstream must exist");
        target_port.store(queued_port, Ordering::Relaxed);
        let queued_runtime = hub.upstreams.lock().await[&queued_id].clone();
        assert!(
            queued_runtime.probe_lock.try_lock().is_ok(),
            "queued background probes must not hold probe_lock while waiting for probe_slots"
        );

        let interactive_hub = hub.clone();
        let interactive_rt = queued_runtime.clone();
        let interactive =
            tokio::spawn(async move { interactive_hub.probe_one(&interactive_rt).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        // Releasing just 2 of the 8 running probes is enough for `probe_one` to
        // run immediately (at most one background waiter sits ahead of it).
        gate.add_permits(2);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), interactive)
            .await
            .expect("interactive probe_one must not starve behind bulk queue")
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_ip.as_deref(), Some("198.51.100.42"));
        // Judge by dial order, not by the total count: once `probe_one` returns
        // its slot is free and more background probes may start before this
        // line runs, depending on scheduling. What matters is that at most a
        // couple of background probes dialed between the first 8 and ours.
        let position = dialed_ports
            .lock()
            .unwrap()
            .iter()
            .position(|&port| port == queued_port)
            .expect("interactive probe must have dialed");
        assert!(
            position <= 10,
            "interactive probe waited behind {} queued background probes",
            position.saturating_sub(8)
        );
        gate.add_permits(20);
    }

    #[tokio::test]
    async fn open_relay_guard_blocks_import_and_upstream_routing_without_users() {
        let dir = std::env::temp_dir().join(format!("warren-open-relay-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let db_path = dir.join("warren.db");
        let store = Arc::new(crate::store::Store::open(db_path.to_str().unwrap()).unwrap());
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Ok(ProbeOk::default()) })),
        );
        let address = start_admin(hub.clone()).await;

        // Without any proxy users, POST /api/upstreams/import must return 409.
        for dry_run in [false, true] {
            let body = serde_json::json!({"text": "http://127.0.0.1:8080", "dry_run": dry_run})
                .to_string();
            let (status, _, _) =
                admin_request(address, "POST", "/api/upstreams/import", &body, true, true).await;
            assert_eq!(status, 409, "dry_run={dry_run}");
        }

        // Simulate a legacy DB that already contains an upstream row with 0 proxy users.
        rusqlite::Connection::open(&db_path)
            .unwrap()
            .execute(
                "INSERT INTO upstreams (name, scheme, host, port, group_name, enabled, created)
                 VALUES ('ext', 'http', '127.0.0.1', 8080, 'vendor', 1, 0)",
                [],
            )
            .unwrap();
        hub.reload_upstreams().await.unwrap();
        let ext_id = store.list_upstreams().unwrap()[0].id;
        hub.record_probe(
            ext_id,
            Ok(ProbeOk {
                country: Some("United States".into()),
                ..ProbeOk::default()
            }),
        )
        .await;
        let mut dev = entry("dev-1", 1);
        dev.name = "dev".into();
        hub.add_node(dev).await;

        // Routing source of truth: no route may return the upstream when auth is off.
        let (pool, _) = hub.route_exits(Route::Pool).await;
        assert_eq!(pool.len(), 1);
        assert!(matches!(pool[0].id, super::ExitId::Node(_)));
        assert!(hub
            .route_exits(Route::Device("ext".into()))
            .await
            .0
            .is_empty());
        assert!(hub.route_exits(Route::ExitType(true)).await.0.is_empty());
        assert!(hub
            .route_exits(Route::Region("United States".into()))
            .await
            .0
            .is_empty());
        assert!(hub
            .route_exits(Route::Group("vendor".into()))
            .await
            .0
            .is_empty());
        assert_eq!(
            hub.route_exits(Route::Device("dev".into())).await.0.len(),
            1
        );

        // Adding a proxy user enables both upstream routing and imports.
        store.add_user("u", "p").unwrap();
        assert_eq!(
            hub.route_exits(Route::Device("ext".into())).await.0.len(),
            1
        );
        assert_eq!(hub.route_exits(Route::ExitType(true)).await.0.len(), 1);
        let (status, _, _) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            r#"{"text":"http://127.0.0.1:8081"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn record_exit_dial_preserves_disabled_and_down_status() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "guarded", 8080);
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();
        let runtime = hub.upstreams.lock().await[&id].clone();
        let stored = runtime.stored.lock().unwrap().clone();
        let exit = super::upstream_snap(&runtime, stored, None);

        for terminal in ["disabled", "down"] {
            *runtime.status.lock().unwrap() = terminal.to_string();
            runtime.probe_fails.store(0, Ordering::Relaxed);
            hub.record_exit_dial(&exit, true, None).await;
            assert_eq!(*runtime.status.lock().unwrap(), terminal);

            runtime.fails.store(UNHEALTHY_AT, Ordering::Relaxed);
            runtime.last_fail.store(unix_now(), Ordering::Relaxed);
            hub.record_exit_dial(&exit, false, Some("dial failed"))
                .await;
            assert_eq!(*runtime.status.lock().unwrap(), terminal);
        }

        // Healthy <-> degraded transitions still work normally.
        *runtime.status.lock().unwrap() = "healthy".to_string();
        runtime.fails.store(UNHEALTHY_AT, Ordering::Relaxed);
        runtime.last_fail.store(unix_now(), Ordering::Relaxed);
        hub.record_exit_dial(&exit, false, Some("dial failed"))
            .await;
        assert_eq!(*runtime.status.lock().unwrap(), "degraded");

        runtime.fails.store(0, Ordering::Relaxed);
        hub.record_exit_dial(&exit, true, None).await;
        assert_eq!(*runtime.status.lock().unwrap(), "healthy");
    }

    #[tokio::test]
    async fn last_checked_is_null_before_first_probe_and_geo_cache_is_capped() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "fresh", 8080);
        let hub = test_hub(
            store,
            Arc::new(|_| {
                Box::pin(async {
                    Ok(ProbeOk {
                        exit_ip: Some("198.51.100.1".into()),
                        ..ProbeOk::default()
                    })
                })
            }),
        );
        hub.reload_upstreams().await.unwrap();
        let address = start_admin(hub.clone()).await;

        let (status, _, body) =
            admin_request(address, "GET", "/api/upstreams", "", true, false).await;
        assert_eq!(status, 200);
        let before: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            before["upstreams"][0]["last_checked"].is_null(),
            "never-probed upstream must serialize last_checked as null: {body}"
        );

        hub.record_probe(
            id,
            Ok(ProbeOk {
                exit_ip: Some("198.51.100.1".into()),
                ..ProbeOk::default()
            }),
        )
        .await;
        let (status, _, body) =
            admin_request(address, "GET", "/api/upstreams", "", true, false).await;
        assert_eq!(status, 200);
        let after: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            after["upstreams"][0]["last_checked"].as_i64().unwrap() > 0,
            "probed upstream must serialize non-null last_checked: {body}"
        );

        // Verify geo_cache oldest-first eviction respects the cap.
        let mut cache = HashMap::new();
        for i in 0..10 {
            super::insert_geo_cache(&mut cache, format!("198.51.100.{i}"), (None, None), 4);
        }
        assert_eq!(cache.len(), 4);
        assert!(cache.contains_key("198.51.100.9"));
        assert!(!cache.contains_key("198.51.100.0"));
    }

    /// The dashboard asks this way when it opens: it wants proxies added from the
    /// command line to show up, but not the list.
    #[tokio::test]
    async fn head_of_api_upstreams_reloads_without_sending_the_list() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let address = start_admin(hub.clone()).await;
        let id = add_test_upstream(&store, "added-elsewhere", 8300);

        let (status, _, _) =
            admin_request(address, "HEAD", "/api/upstreams", "", false, false).await;
        assert_eq!(status, 401);
        assert!(hub.upstreams.lock().await.is_empty());

        let (status, _, body) =
            admin_request(address, "HEAD", "/api/upstreams", "", true, false).await;
        assert_eq!(status, 200);
        assert_eq!(body, "");
        assert!(hub.upstreams.lock().await.contains_key(&id));
    }

    #[tokio::test]
    async fn api_upstreams_and_api_pool_return_deterministic_order() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        // Insert 12 upstreams so numeric ordering (2 < 10) differs from string ordering.
        let mut expected_ids = Vec::new();
        for idx in 0..12u16 {
            expected_ids.push(add_test_upstream(
                &store,
                &format!("up-order-{idx}"),
                8300 + idx,
            ));
        }
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();
        let mut dev_a = entry("dev-b-id", 1);
        dev_a.name = "dev-first".into();
        let mut dev_b = entry("dev-a-id", 2);
        dev_b.name = "dev-second".into();
        hub.add_node(dev_a).await;
        hub.add_node(dev_b).await;

        let address = start_admin(hub).await;
        let (status, _, body) =
            admin_request(address, "GET", "/api/upstreams", "", true, false).await;
        assert_eq!(status, 200);
        let got_ids: Vec<i64> = serde_json::from_str::<serde_json::Value>(&body).unwrap()
            ["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_i64().unwrap())
            .collect();
        assert_eq!(got_ids, expected_ids);

        let (status, _, body) = admin_request(address, "GET", "/api/pool", "", true, false).await;
        assert_eq!(status, 200);
        let pool_ids: Vec<String> = serde_json::from_str::<serde_json::Value>(&body).unwrap()
            ["exits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_string())
            .collect();
        let mut expected_pool = vec!["node:dev-b-id".to_string(), "node:dev-a-id".to_string()];
        expected_pool.extend(expected_ids.iter().map(|id| format!("up:{id}")));
        assert_eq!(pool_ids, expected_pool);
    }

    /// Ask with exactly these headers. The head in lower case without its date, and
    /// the body as it came.
    async fn raw_request(
        address: std::net::SocketAddr,
        request: &str,
        headers: &[&str],
        body: &str,
    ) -> (String, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let headers = headers.join("\r\n");
        let length = body.len();
        let request = format!(
            "{request} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {length}\r\nConnection: close\r\n{headers}\r\n\r\n{body}"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        let end = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(answer[..end].to_vec()).unwrap();
        let head = head.to_ascii_lowercase();
        let head: Vec<&str> = head.lines().filter(|l| !l.starts_with("date:")).collect();
        (head.join("\n"), answer[end + 4..].to_vec())
    }

    fn gunzip(data: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(data)
            .read_to_end(&mut plain)
            .unwrap();
        plain
    }

    #[tokio::test]
    async fn only_the_dashboard_gets_compressed_answers() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        for i in 0..20 {
            add_test_upstream(&store, &format!("proxy-{i}"), 8300 + i);
        }
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();
        let address = start_admin(hub).await;
        let token = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let auth = format!("Authorization: Basic {token}");
        let auth = auth.as_str();
        let (admin, gzip) = ("X-Warren-Admin: 1", "Accept-Encoding: gzip, deflate");
        let zipped = |head: &str| head.contains("\ncontent-encoding: gzip");

        // Scripts get what they always got, to the byte, when either header is missing.
        let (script, plain) = raw_request(address, "GET /api/pool", &[auth], "").await;
        assert!(script.starts_with("http/1.1 200"));
        assert!(!script.contains("vary") && !zipped(&script));
        assert!(plain.starts_with(b"{\"exits\":["));
        let curl = raw_request(address, "GET /api/pool", &[auth, gzip], "").await;
        assert_eq!(curl, (script.clone(), plain.clone()));
        for refusal in ["Accept-Encoding: br", "Accept-Encoding: gzip;q=0"] {
            let (head, body) =
                raw_request(address, "GET /api/pool", &[auth, admin, refusal], "").await;
            assert_eq!(body, plain);
            assert_eq!(head.replace("vary: accept-encoding\n", ""), script);
            assert!(!zipped(&head));
        }

        // The dashboard gets the same, smaller.
        let (head, body) = raw_request(address, "GET /api/pool", &[auth, admin, gzip], "").await;
        assert!(head.starts_with("http/1.1 200") && zipped(&head));
        assert!(head.contains("\nvary: accept-encoding"));
        assert!(head.contains("\ncache-control: no-store"));
        assert!(head.contains(&format!("\ncontent-length: {}", body.len())));
        assert!(body.len() * 3 < plain.len());
        assert_eq!(gunzip(&body), plain);

        // Short answers, changes, and refusals stay as they are.
        let (head, body) = raw_request(address, "GET /api/users", &[auth, admin, gzip], "").await;
        assert!(!head.contains("vary") && !zipped(&head) && body.starts_with(b"["));
        let list: String = (0..40)
            .map(|i| format!("127.0.0.1:{}\n", 9000 + i))
            .collect();
        let import = serde_json::json!({"text": list, "dry_run": true}).to_string();
        let post = "POST /api/upstreams/import";
        let (head, body) = raw_request(address, post, &[auth, admin, gzip], &import).await;
        assert!(head.starts_with("http/1.1 200") && body.len() > 1024);
        assert!(!head.contains("vary") && !zipped(&head));
        let refused = raw_request(address, "GET /api/pool", &[], "").await;
        assert!(refused.0.starts_with("http/1.1 401"));
        let same = raw_request(address, "GET /api/pool", &[admin, gzip], "").await;
        assert_eq!(same, refused);
    }

    #[tokio::test]
    async fn the_page_is_compressed_for_who_is_signed_in() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let address = start_admin(hub).await;
        let token = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let auth = format!("Authorization: Basic {token}");
        let gzip = "Accept-Encoding: gzip, deflate, br";
        let page = crate::admin_ui::DASHBOARD.as_bytes();

        let (head, body) = raw_request(address, "GET /", &[&auth], "").await;
        assert!(head.contains("\nvary: accept-encoding") && !head.contains("content-encoding"));
        assert!(body == page);
        for _ in 0..2 {
            let (head, body) = raw_request(address, "GET /", &[&auth, gzip], "").await;
            assert!(head.contains("\nvary: accept-encoding"));
            assert!(head.contains("\ncontent-encoding: gzip"));
            assert!(head.contains("\ncontent-type: text/html; charset=utf-8"));
            assert!(body.len() * 3 < page.len());
            assert!(gunzip(&body) == page);
        }

        // The sign-in page is as it was, whatever was asked for.
        let sign_in = raw_request(address, "GET /", &[], "").await;
        assert!(sign_in.0.starts_with("http/1.1 401"));
        assert_eq!(sign_in.1, crate::admin_ui::SIGN_IN.as_bytes());
        assert_eq!(raw_request(address, "GET /", &[gzip], "").await, sign_in);
    }

    /// On one thread, so an answer that is built on it stops everything else.
    #[tokio::test]
    async fn the_hub_goes_on_while_the_dashboard_is_answered() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let id = add_test_upstream(&store, "slow-row", 8300);
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        hub.reload_upstreams().await.unwrap();
        let runtime = hub.upstreams.lock().await[&id].clone();
        let address = start_admin(hub.clone()).await;

        // The answer can't get past this row until everything else was done, or for 10 s.
        let (let_go, done) = std::sync::mpsc::channel();
        let (held, holding) = std::sync::mpsc::channel();
        let row = runtime.clone();
        let holder = std::thread::spawn(move || {
            let _row = row.last_error.lock().unwrap();
            held.send(()).unwrap();
            done.recv_timeout(std::time::Duration::from_secs(10))
        });
        holding.recv().unwrap();
        let answer = tokio::spawn(async move {
            admin_request(address, "GET", "/api/pool", "", true, false).await
        });
        // The hub, this test and the holder know the row, and then the answer does.
        while Arc::strong_count(&runtime) < 4 && !holder.is_finished() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        drop(hub.nodes.lock().await);
        drop(hub.upstreams.lock().await);
        let (status, _, _) = admin_request(address, "GET", "/api/info", "", true, false).await;
        assert_eq!(status, 200);
        let _ = let_go.send(());
        assert_eq!(
            holder.join().unwrap(),
            Ok(()),
            "everything waited for the answer"
        );

        let (status, _, body) = answer.await.unwrap();
        assert_eq!(status, 200);
        assert!(body.contains("slow-row"));
    }

    #[tokio::test]
    async fn approving_gives_no_more_than_it_says() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let address = start_admin(hub).await;
        for (key, body, status, access) in [
            ("aa", r#"{"access":true}"#, 204, true),
            ("ab", r#"{"access":false}"#, 204, false),
            ("ac", "", 204, false),
            ("ad", r#"{"acces":false}"#, 400, false),
            ("ae", "yes", 400, false),
        ] {
            store.add_pending(key, key, "CODE").unwrap();
            let path = format!("/api/pending/{key}/approve");
            let answer = admin_request(address, "POST", &path, body, true, true).await;
            assert_eq!(answer.0, status, "{body}");
            assert_eq!(store.is_node_approved(key).unwrap(), status == 204);
            assert_eq!(store.node_access(key).unwrap(), access, "{body}");
        }

        // A token's permission can change without repeating its name.
        store.add_token("tok", "phones").unwrap();
        let change = r#"{"access":false}"#;
        let answer = admin_request(address, "PATCH", "/api/tokens/tok", change, true, true).await;
        assert_eq!(answer.0, 204);
        assert!(!store.token_access("tok").unwrap());
        assert_eq!(store.list_tokens().unwrap()[0].1, "phones");
        let answer = admin_request(address, "PATCH", "/api/tokens/no", change, true, true).await;
        assert_eq!(answer.0, 404);
    }

    #[tokio::test]
    async fn only_the_device_that_was_asked_can_say_no() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let (asked, mut requests) = mpsc::unbounded_channel();
        let (other, _requests) = mpsc::unbounded_channel();
        let asking = {
            let (hub, asked) = (hub.clone(), asked.clone());
            tokio::spawn(async move {
                let dial = |conn_id, nonce| warren_proto::HubToNode::UdpOpen { conn_id, nonce };
                hub.ask_device(&asked, dial, std::time::Duration::from_secs(5))
                    .await
                    .err()
            })
        };
        let Some(warren_proto::HubToNode::UdpOpen { conn_id, .. }) = requests.recv().await else {
            panic!("not asked");
        };
        hub.dial_failed(&other, conn_id, "meddling".into()).await;
        hub.dial_failed(&asked, conn_id, "no route".into()).await;
        assert_eq!(asking.await.unwrap().as_deref(), Some("no route"));
    }

    /// A device can wait for many answers, but not for so many that its exit has
    /// no room left for others. One more is refused, and never waits.
    #[tokio::test]
    async fn a_device_may_wait_for_many_answers_but_not_for_any_number() {
        use crate::{conn::Conn, mux, wire};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use warren_proto::{ClientReply, ClientReq, Exit, HubToNode, NodeId};
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        assert!(store.approve_node_if_name_free("pk", "me", true).unwrap());
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let (exit, mut dials) = mpsc::unbounded_channel();
        let mut node = entry("exit", 1);
        node.tx = exit.clone();
        node.protocol_version = super::CLIENT_MIN_VERSION;
        hub.add_node(node).await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (near, far) = tokio::join!(near, listener.accept());
        let (near, far) = (near.unwrap(), far.unwrap().0);
        near.set_nodelay(true).unwrap();
        far.set_nodelay(true).unwrap();
        let (opener, _near) = mux::client(Conn::Plain(near));
        let (mut streams, _far) = mux::server(Conn::Plain(far));
        let me = super::mesh::Caller::new("pk".into(), NodeId("me".into()), "me".into());
        let me = Arc::new(me);
        // Ask for a connection, as the device does.
        let mut ask = async || {
            let mut near = mux::open(&opener).await.unwrap();
            near.write_all(b"?").await.unwrap();
            let mut far = streams.recv().await.unwrap();
            far.read_u8().await.unwrap();
            let request = ClientReq::Tcp {
                host: "198.51.100.1".into(),
                port: 80,
                exit: Exit::Any,
            };
            let (hub, me) = (hub.clone(), me.clone());
            tokio::spawn(async move { super::mesh::serve(request, far, &me, &hub).await });
            near
        };
        let mut waiting = Vec::new();
        let mut conn = 0;
        for _ in 0..super::mesh::MAX_DIALS {
            waiting.push(ask().await);
            let Some(HubToNode::Dial { conn_id, .. }) = dials.recv().await else {
                panic!("not tried");
            };
            conn = conn_id;
        }
        let soon = std::time::Duration::from_secs(5);
        let mut more = ask().await;
        let answer = wire::read_msg::<_, ClientReply>(&mut more);
        let answer = tokio::time::timeout(soon, answer).await.unwrap().unwrap();
        assert!(matches!(answer, ClientReply::Err { .. }), "{answer:?}");
        assert!(dials.try_recv().is_err(), "the exit was asked all the same");

        // With one answer less to wait for, there is room again.
        hub.dial_failed(&exit, conn, "no route".into()).await;
        let mut last = waiting.pop().unwrap();
        let answer = wire::read_msg::<_, ClientReply>(&mut last).await.unwrap();
        assert!(matches!(answer, ClientReply::Err { .. }), "{answer:?}");
        waiting.push(ask().await);
        let dial = tokio::time::timeout(soon, dials.recv()).await.unwrap();
        assert!(matches!(dial, Some(HubToNode::Dial { .. })));
    }

    /// A device can be a busy exit and use the network itself as much as it may, and
    /// some of what it gave up is still under way at the hub.
    #[tokio::test]
    async fn a_link_carries_all_that_may_be_on_it_at_once() {
        use super::mux;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let own = mux::MAX_CLIENT_STREAMS + super::mesh::MAX_DIALS;
        let all = own + (super::MAX_FOR_DEVICES + super::MAX_FOR_CLIENTS) as usize;
        let (opener, mut streams, _link) = mux::tests::link().await;
        let mut open = Vec::new();
        while open.len() < all {
            let Ok(mut near) = mux::open(&opener).await else {
                panic!("the link broke with {} of {all}", open.len());
            };
            near.write_all(b"?").await.unwrap();
            open.push((near, streams.recv().await.unwrap()));
        }
        let (near, far) = &mut open[0];
        far.write_all(b"!").await.unwrap();
        assert_eq!(near.read_u8().await.unwrap(), b'!');
    }

    #[test]
    fn a_computer_does_not_take_the_places_of_proxy_clients() {
        let exit = entry("home", 1).snap();
        let laptop: Vec<_> = std::iter::from_fn(|| exit.slot(super::For::Device)).collect();
        assert_eq!(laptop.len(), super::MAX_FOR_DEVICES_OLD as usize);
        let clients: Vec<_> = std::iter::from_fn(|| exit.slot(super::For::Client)).collect();
        assert_eq!(clients.len(), super::MAX_FOR_CLIENTS as usize);
        assert_eq!(exit.load.total() as usize, laptop.len() + clients.len());
        drop(laptop);
        assert_eq!(exit.load.total(), super::MAX_FOR_CLIENTS);
    }

    #[test]
    fn proxy_clients_get_more_of_an_exit_but_leave_room_for_devices() {
        for (version, most) in [
            (super::CLIENT_MIN_VERSION, super::MAX_FOR_DEVICES),
            (super::CLIENT_MIN_VERSION - 1, super::MAX_FOR_DEVICES_OLD),
        ] {
            let mut exit = entry("home", 1);
            exit.protocol_version = version;
            let exit = exit.snap();
            let all = |whom| std::iter::from_fn(|| exit.slot(whom)).collect::<Vec<_>>();
            let clients = all(super::For::Client);
            assert_eq!(clients.len() as u32, most / 2);
            // Together no more than the link carried before: beyond that it breaks.
            let laptop = all(super::For::Device);
            assert_eq!(exit.load.total(), most + super::MAX_FOR_CLIENTS);
            assert!(laptop.len() as u32 > most / 2);

            // Clients take from the free places only, except for their own ones.
            drop(clients);
            let clients = all(super::For::Client);
            assert_eq!(clients.len() as u32, super::MAX_FOR_CLIENTS);
        }
    }

    #[tokio::test]
    async fn admin_api_errors_return_json_error_bodies() {
        let store = Arc::new(crate::store::Store::open(":memory:").unwrap());
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let address = start_admin(hub.clone()).await;

        let parse_error = |body: &str| -> String {
            let v: serde_json::Value =
                serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {body}"));
            v["error"]
                .as_str()
                .unwrap_or_else(|| panic!("missing string `error` field: {body}"))
                .to_string()
        };

        // Import 409 without proxy users must carry NO_PROXY_USERS_ERR.
        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            r#"{"text":"http://127.0.0.1:8080"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 409);
        assert_eq!(parse_error(&body), crate::store::NO_PROXY_USERS_ERR);

        // Users: 400 invalid, 204 create, 409 duplicate, 404 missing password update/delete.
        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/users",
            r#"{"username":"bad+user","password":"secret"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 400);
        assert!(parse_error(&body).contains('+'));

        let (status, _, _) = admin_request(
            address,
            "POST",
            "/api/users",
            r#"{"username":"alice","password":"secret"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 204);

        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/users",
            r#"{"username":"alice","password":"other"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 409);
        assert!(parse_error(&body).contains("already exists"));

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            "/api/users/ghost",
            r#"{"password":"new"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 404);
        assert!(parse_error(&body).contains("not found"));

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            "/api/users/alice",
            r#"{"password":""}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 400);
        assert!(parse_error(&body).contains("empty"));

        // Import 413 (size / line cap) and 422 (invalid group / default_scheme).
        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            &serde_json::json!({"text": "x".repeat(256 * 1024 + 1)}).to_string(),
            true,
            true,
        )
        .await;
        assert_eq!(status, 413);
        assert!(parse_error(&body).contains("256 KiB"));

        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            r#"{"text":"http://127.0.0.1:8080","group":"bad group"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 422);
        assert!(parse_error(&body).contains("group"));

        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/upstreams/import",
            r#"{"text":"127.0.0.1:8080","default_scheme":"ftp"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 422);
        assert!(parse_error(&body).contains("default_scheme"));

        // Seed two upstreams so PATCH 409 distinguishes name vs endpoint collision.
        let id1 = add_test_upstream(&store, "alpha", 8401);
        let id2 = add_test_upstream(&store, "beta", 8402);
        hub.reload_upstreams().await.unwrap();

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            &format!("/api/upstreams/{id2}"),
            r#"{"name":"alpha"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 409);
        assert!(parse_error(&body).contains("name"));

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            &format!("/api/upstreams/{id2}"),
            r#"{"url":"http://127.0.0.1:8401"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 409);
        assert!(parse_error(&body).contains("endpoint"));

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            &format!("/api/upstreams/{id1}"),
            r#"{"group":"bad group"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 422);
        assert!(parse_error(&body).contains("group"));

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            "/api/upstreams/99999",
            r#"{"name":"other"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 404);
        assert!(parse_error(&body).contains("not found"));

        let (status, _, body) =
            admin_request(address, "DELETE", "/api/upstreams/99999", "", true, true).await;
        assert_eq!(status, 404);
        assert!(parse_error(&body).contains("not found"));

        // Deleting last proxy user while upstreams exist returns 409 with actionable guidance.
        let (status, _, body) =
            admin_request(address, "DELETE", "/api/users/alice", "", true, true).await;
        assert_eq!(status, 409);
        let err = parse_error(&body);
        assert!(err.contains("last proxy user") && err.contains("external proxies"));

        // Tokens 400/404 and pending approve/deny 404.
        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/tokens",
            r#"{"name":"bad space"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 400);
        assert!(!parse_error(&body).is_empty());

        let (status, _, body) = admin_request(
            address,
            "PATCH",
            "/api/tokens/missing-tok",
            r#"{"name":"valid"}"#,
            true,
            true,
        )
        .await;
        assert_eq!(status, 404);
        assert!(parse_error(&body).contains("not found"));

        let (status, _, body) = admin_request(
            address,
            "POST",
            "/api/pending/nonexistent/approve",
            "",
            true,
            true,
        )
        .await;
        assert_eq!(status, 404);
        assert!(parse_error(&body).contains("not found"));

        let (status, _, body) = admin_request(
            address,
            "DELETE",
            "/api/pending/nonexistent",
            "",
            true,
            true,
        )
        .await;
        assert_eq!(status, 404);
        assert!(parse_error(&body).contains("not found"));
    }

    // The /api/proxies URL-building decision across its input space: proxy user
    // present vs absent, and the newline join used by ?format=txt. The device
    // pin (user+name) must survive both credential states.
    #[test]
    fn proxy_pin_url_matrix() {
        let p = "warren.doedja.com:8000";
        // With a proxy user: embeds user+name:pass, pinned to the device.
        assert_eq!(
            proxy_pin_url(Some(("acme", "s3cret")), "tokyo-1", p),
            "http://acme+tokyo-1:s3cret@warren.doedja.com:8000"
        );
        assert_eq!(
            proxy_pin_url(Some(("acme", "s3cret")), "paris-2", p),
            "http://acme+paris-2:s3cret@warren.doedja.com:8000"
        );
        // No proxy user (open ports): empty base still parses to the device pin.
        assert_eq!(
            proxy_pin_url(None, "tokyo-1", p),
            "http://+tokyo-1@warren.doedja.com:8000"
        );
        // Newline join is exactly what /api/proxies?format=txt returns.
        let txt = ["tokyo-1", "paris-2"]
            .iter()
            .map(|n| proxy_pin_url(Some(("acme", "s3cret")), n, p))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            txt,
            "http://acme+tokyo-1:s3cret@warren.doedja.com:8000\n\
             http://acme+paris-2:s3cret@warren.doedja.com:8000"
        );
    }

    #[test]
    fn admin_mutate_guard_requires_auth_and_csrf_header() {
        let tok = "secret";
        let basic = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let auth = || HeaderValue::from_str(&format!("Basic {basic}")).unwrap();

        // Both present -> ok.
        let mut h = HeaderMap::new();
        h.insert("authorization", auth());
        h.insert("x-warren-admin", HeaderValue::from_static("1"));
        assert!(admin_mutate_ok(&h, tok).is_ok());

        // Authed but no CSRF header -> 403 (blocks cross-site requests carrying
        // the browser's cached Basic creds).
        let mut h = HeaderMap::new();
        h.insert("authorization", auth());
        assert_eq!(admin_mutate_ok(&h, tok).unwrap_err(), StatusCode::FORBIDDEN);

        // CSRF header but bad/no token -> 401.
        let mut h = HeaderMap::new();
        h.insert("x-warren-admin", HeaderValue::from_static("1"));
        assert_eq!(
            admin_mutate_ok(&h, tok).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    pub(super) fn entry(id: &str, conn_seq: u64) -> NodeEntry {
        let (tx, _rx) = mpsc::unbounded_channel();
        NodeEntry {
            id: NodeId(id.to_string()),
            name: "n".into(),
            since: 0,
            tx,
            fails: Arc::new(AtomicU32::new(0)),
            last_fail: Arc::new(AtomicI64::new(0)),
            host_fails: Arc::new(Mutex::new(HashMap::new())),
            load: Load::default(),
            protocol_version: 6,
            agent_version: "0.4.6".into(),
            info: Arc::new(Mutex::new(NodeReport::default())),
            group: None,
            addr: None,
            share: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            conn_seq,
            pubkey: String::new(),
            shutdown: Arc::new(Notify::new()),
        }
    }

    #[test]
    fn route_rank_orders_healthy_least_loaded_first() {
        // (eff_fails, host_fails, in_flight)
        let healthy_idle = route_rank(0, 0, (false, 0));
        let healthy_busy = route_rank(0, 0, (false, 5));
        let host_unhealthy = route_rank(0, UNHEALTHY_AT, (false, 0));
        let globally_unhealthy = route_rank(UNHEALTHY_AT, 0, (false, 0));
        // Healthy idle beats healthy-but-busy (least in-flight wins within a tier).
        assert!(healthy_idle < healthy_busy);
        // Any healthy node beats one that is unhealthy on this host.
        assert!(healthy_busy < host_unhealthy);
        // Host-unhealthy (still globally ok) is tried before a globally-unhealthy node.
        assert!(host_unhealthy < globally_unhealthy);
        // A shuffled set sorts healthy-first, globally-unhealthy-last.
        let mut v = vec![
            globally_unhealthy,
            healthy_busy,
            host_unhealthy,
            healthy_idle,
        ];
        v.sort();
        assert_eq!(
            v,
            vec![
                healthy_idle,
                healthy_busy,
                host_unhealthy,
                globally_unhealthy
            ]
        );
    }

    #[test]
    fn ct_eq_matches_only_identical_bytes() {
        assert!(ct_eq(b"s3cret-token", b"s3cret-token"));
        assert!(!ct_eq(b"s3cret-token", b"s3cret-toke!")); // same length, last byte differs
        assert!(!ct_eq(b"short", b"longer-token")); // length mismatch
        assert!(ct_eq(b"", b"")); // empty equals empty
    }

    #[test]
    fn effective_fails_expires_and_resets() {
        let w = HEALTH_WINDOW_SECS;
        // No failures: always healthy, regardless of timestamps.
        assert_eq!(effective_fails(0, 0, 1_000), 0);
        // Recent failures (within the window) still count toward unhealthy.
        assert_eq!(effective_fails(4, 1_000, 1_000), 4);
        assert_eq!(effective_fails(4, 1_000, 1_000 + w), 4);
        // Once the last failure is older than the window, it stops counting, so a
        // node that simply stopped failing (or went idle) reads as healthy again.
        assert_eq!(effective_fails(4, 1_000, 1_000 + w + 1), 0);
        // A backwards clock (now < last_fail) must not underflow; keep counting.
        assert_eq!(effective_fails(4, 1_000, 500), 4);
    }

    #[test]
    fn add_displaces_stale_same_id() {
        // A node reconnecting (same id, new conn_seq) must not leave a stale
        // duplicate behind: the newest connection replaces the old entry.
        let mut nodes = Vec::new();
        displace_and_push(&mut nodes, entry("yuki", 1));
        displace_and_push(&mut nodes, entry("yuki", 2));
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].conn_seq, 2);
    }

    #[test]
    fn add_keeps_distinct_ids() {
        let mut nodes = Vec::new();
        displace_and_push(&mut nodes, entry("yuki", 1));
        displace_and_push(&mut nodes, entry("kukky", 1));
        assert_eq!(nodes.len(), 2);
    }

    #[test]
    fn reap_stale_keeps_live_reconnect() {
        // The core bug: two connections briefly overlap for one id. Reaping the
        // stale one (seq 1) must leave the live one (seq 2) routable, and report
        // that the id is still present so its byte/stat counters survive.
        let mut nodes = vec![entry("yuki", 1), entry("yuki", 2)];
        let id_still_present = remove_conn(&mut nodes, &NodeId("yuki".into()), 1);
        assert!(id_still_present);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].conn_seq, 2);
    }

    #[test]
    fn reap_after_displace_is_noop_for_live() {
        // Real flow: seq 2 already displaced seq 1 on enroll. When seq 1's dead
        // socket finally times out and reaps itself, it must touch nothing.
        let mut nodes = vec![entry("yuki", 2)];
        let id_still_present = remove_conn(&mut nodes, &NodeId("yuki".into()), 1);
        assert!(id_still_present);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].conn_seq, 2);
    }

    #[test]
    fn reap_last_connection_reports_gone() {
        // When the only connection for an id is removed, the id is fully gone so
        // the caller knows to purge its per-id byte/stat counters.
        let mut nodes = vec![entry("yuki", 1)];
        let id_still_present = remove_conn(&mut nodes, &NodeId("yuki".into()), 1);
        assert!(!id_still_present);
        assert!(nodes.is_empty());
    }

    #[test]
    fn success_pct_no_dials_is_none() {
        // Fresh node, no dials yet: dash in the dashboard, never a divide-by-zero.
        assert_eq!(success_pct(0, 0), None);
        assert_eq!(success_pct(5, 0), None); // total drives it, not ok
    }

    #[test]
    fn success_pct_math() {
        assert_eq!(success_pct(1, 1), Some(100.0));
        assert_eq!(success_pct(0, 1), Some(0.0));
        assert_eq!(success_pct(1, 2), Some(50.0));
        assert_eq!(success_pct(98, 100), Some(98.0));
    }

    #[test]
    fn route_parsing() {
        assert_eq!(parse_route("me"), ("me", Route::Pool));
        assert_eq!(
            parse_route("me+phone"),
            ("me", Route::Device("phone".into()))
        );
        // empty selector is ignored (whole pool)
        assert_eq!(parse_route("me+"), ("me+", Route::Pool));
        // only the first + splits; later ones are part of the device name
        assert_eq!(parse_route("me+a+b"), ("me", Route::Device("a+b".into())));
        // sticky session
        assert_eq!(
            parse_route("me-session-ab12"),
            ("me", Route::Session("ab12".into()))
        );
        // -session- takes priority over +
        assert_eq!(
            parse_route("me-session-k+x"),
            ("me", Route::Session("k+x".into()))
        );
        // region tag
        assert_eq!(
            parse_route("me-region-Indonesia"),
            ("me", Route::Region("Indonesia".into()))
        );
        // group tag (enroll-token name)
        assert_eq!(
            parse_route("me-group-residential"),
            ("me", Route::Group("residential".into()))
        );
        // empty group selector is ignored (whole pool)
        assert_eq!(parse_route("me-group-"), ("me-group-", Route::Pool));
        assert_eq!(
            parse_route("me-type-device"),
            ("me", Route::ExitType(false))
        );
        assert_eq!(
            parse_route("me-type-external"),
            ("me", Route::ExitType(true))
        );
    }
}
