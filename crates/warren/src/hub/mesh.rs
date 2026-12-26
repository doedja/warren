//! Requests a device makes for itself: connect somewhere, reach another device
//! by name, or list who is on the network.
//!
//! They arrive as extra streams on the link the device already holds, so the
//! device is known by its key and needs no proxy password. What it may do is
//! decided by its `access` setting, read from the store on every request so that
//! switching it off takes effect at once.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{copy_bidirectional, AsyncReadExt};
use tokio::time::{timeout, Duration};
use warren_proto::{ClientReply, ClientReq, Exit, NodeId, SELF_HOST};

use super::{
    upstream_routing_status, ExitDialer, ExitId, ExitSnap, Hub, NodeEntry, Route, UDP_MIN_VERSION,
};
use crate::mux::MuxStream;
use crate::peers::{self, addr_ip, device_ref, DeviceRef, Me, Network, Peer};
use crate::wire::write_msg;

/// Connections one device may hold through a single exit it asked for. Well
/// above the pool's per-node cap (a whole computer's traffic goes through one
/// exit), and below the 512 streams a pre-0.6 node's link can carry.
const MAX_INFLIGHT_DEVICE: u32 = 400;

/// Give up on the reply to a device after this long, so one that stopped reading
/// cannot hold a task.
const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// The device a stream came from.
pub(super) struct Caller {
    pub pubkey: String,
    pub id: NodeId,
    pub name: String,
}

pub(super) async fn serve(
    req: ClientReq,
    mut stream: MuxStream,
    caller: &Caller,
    hub: &Arc<Hub>,
) -> Result<()> {
    match &req {
        ClientReq::Peers => {
            let network = network(hub, caller).await?;
            let json = serde_json::to_string(&network)?;
            return reply(&mut stream, ClientReply::Peers { json }).await;
        }
        ClientReq::Leave => {
            hub.store.delete_node(&caller.pubkey)?;
            tracing::info!(name = %caller.name, "device left the network");
            reply(&mut stream, ClientReply::Ok).await?;
            // It hangs up once it has the answer, which cutting the link now
            // could lose.
            let _ = timeout(Duration::from_secs(2), stream.read(&mut [0])).await;
            hub.disconnect_node(&caller.pubkey).await;
            return Ok(());
        }
        ClientReq::Tcp { .. } | ClientReq::Udp { .. } => {}
    }
    // A store error counts as "no".
    if !hub.store.node_access(&caller.pubkey).unwrap_or(false) {
        let reason = "this device may only share its connection; \
                      allow it to use the network in the dashboard"
            .to_string();
        return reply(&mut stream, ClientReply::Err { reason }).await;
    }
    match req {
        ClientReq::Tcp { host, port, exit } => tcp(host, port, exit, stream, caller, hub).await,
        ClientReq::Udp { exit } => udp(exit, stream, caller, hub).await,
        ClientReq::Peers | ClientReq::Leave => unreachable!("answered above"),
    }
}

async fn reply(stream: &mut MuxStream, msg: ClientReply) -> Result<()> {
    timeout(REPLY_TIMEOUT, write_msg(stream, &msg)).await??;
    Ok(())
}

async fn tcp(
    host: String,
    port: u16,
    exit: Exit,
    mut stream: MuxStream,
    caller: &Caller,
    hub: &Arc<Hub>,
) -> Result<()> {
    let target = match (&exit, device_ref(&host)) {
        // Named by the address itself, whatever exit is selected.
        (_, Some(device)) => find_device(hub, &device)
            .await
            .map(|d| (vec![d], SELF_HOST)),
        (Exit::Device(name), None) => find_device(hub, &named(name))
            .await
            .map(|d| (vec![d], SELF_HOST)),
        _ => exits(hub, &exit, caller)
            .await
            .map(|exits| (exits, host.as_str())),
    };
    let connected = match target {
        Ok((exits, host)) => {
            hub.connect_via(exits, host, port, MAX_INFLIGHT_DEVICE)
                .await
        }
        Err(reason) => Err(reason),
    };
    let mut connected = match connected {
        Ok(connected) => connected,
        Err(reason) => return reply(&mut stream, ClientReply::Err { reason }).await,
    };
    reply(&mut stream, ClientReply::Ok).await?;
    if let Ok((a, b)) = copy_bidirectional(&mut stream, &mut connected.stream).await {
        hub.add_exit_bytes(&connected.exit, "", a + b).await;
    }
    Ok(())
}

async fn udp(exit: Exit, mut stream: MuxStream, caller: &Caller, hub: &Arc<Hub>) -> Result<()> {
    let candidates = match &exit {
        Exit::Device(name) => find_device(hub, &named(name)).await.map(|d| vec![d]),
        _ => exits(hub, &exit, caller).await,
    };
    let opened = match candidates {
        Ok(exits) => hub.open_udp(&exits, MAX_INFLIGHT_DEVICE).await,
        Err(reason) => Err(reason),
    };
    match opened {
        Ok(mut relay) => {
            reply(&mut stream, ClientReply::Ok).await?;
            // Both ends speak UdpDatagram frames, so the hub only copies.
            if let Ok((a, b)) = copy_bidirectional(&mut stream, &mut relay.stream).await {
                hub.add_exit_bytes(&relay.exit, "", a + b).await;
            }
            Ok(())
        }
        Err(reason) => reply(&mut stream, ClientReply::Err { reason }).await,
    }
}

/// The exits a request may use, never the device that asked.
async fn exits(hub: &Hub, exit: &Exit, caller: &Caller) -> Result<Vec<ExitSnap>, String> {
    let (route, none) = match exit {
        Exit::Any => (Route::Pool, "no other device is online".to_string()),
        Exit::Name(name) => (Route::Device(name.clone()), format!("{name} is offline")),
        Exit::Region(c) => (
            Route::Region(c.clone()),
            format!("no device in {c} is online"),
        ),
        Exit::Group(g) => (
            Route::Group(g.clone()),
            format!("no device in group {g} is online"),
        ),
        Exit::Device(name) => return Err(format!("{name} is a device, not an exit")),
    };
    // Devices are authenticated by their key, so external proxies are allowed.
    let (mut exits, _) = hub.route_exits_with_policy(route, true).await;
    exits.retain(|e| e.id != ExitId::Node(caller.id.clone()));
    if exits.is_empty() {
        return Err(none);
    }
    Ok(exits)
}

impl NodeEntry {
    /// Routing view of a device reached as itself, whether or not it shares its
    /// connection.
    pub(super) fn snap(&self) -> ExitSnap {
        ExitSnap {
            id: ExitId::Node(self.id.clone()),
            name: self.name.clone(),
            group: self.group.clone(),
            country: self.info.lock().unwrap().country.clone(),
            dialer: ExitDialer::Node {
                tx: self.tx.clone(),
                protocol_version: self.protocol_version,
            },
            fails: self.fails.clone(),
            last_fail: self.last_fail.clone(),
            host_fails: self.host_fails.clone(),
            in_flight: self.in_flight.clone(),
        }
    }

    fn answers_to(&self, device: &DeviceRef) -> bool {
        match device {
            DeviceRef::Label(label) => peers::label(&self.name) == *label,
            DeviceRef::Addr(addr) => self.addr == Some(*addr),
        }
    }
}

/// The device an [`Exit::Device`] means: its address, or its name.
fn named(name: &str) -> DeviceRef {
    device_ref(name).unwrap_or_else(|| DeviceRef::Label(peers::label(name)))
}

/// Look up one device by name or address. The error says why it can't be
/// reached: offline and unknown are different problems for the person asking.
pub(super) async fn find_device(hub: &Hub, device: &DeviceRef) -> Result<ExitSnap, String> {
    if let Some(node) = hub.nodes.lock().await.iter().find(|n| n.answers_to(device)) {
        return Ok(node.snap());
    }
    let known = hub.store.list_nodes().unwrap_or_default();
    let offline = known.iter().find(|n| match device {
        DeviceRef::Label(label) => peers::label(&n.name) == *label,
        DeviceRef::Addr(addr) => n.addr == Some(*addr),
    });
    Err(match (offline, device) {
        (Some(node), _) => format!("{} is offline", node.name),
        (None, DeviceRef::Label(label)) => format!("no device called '{label}'"),
        (None, DeviceRef::Addr(addr)) => format!("no device at {}", addr_ip(*addr)),
    })
}

/// The network as this device may see it. One that only shares its connection
/// learns nothing about the others.
async fn network(hub: &Hub, caller: &Caller) -> Result<Network> {
    let known = hub.store.list_nodes()?;
    let me = known.iter().find(|n| n.pubkey == caller.pubkey);
    let mut network = Network {
        hub_version: env!("CARGO_PKG_VERSION").to_string(),
        me: Me {
            name: caller.name.clone(),
            ip: me.and_then(|n| n.addr).map(addr_ip),
            access: me.is_some_and(|n| n.access),
        },
        peers: Vec::new(),
    };
    if !network.me.access {
        return Ok(network);
    }
    {
        let nodes = hub.nodes.lock().await;
        for stored in known.iter().filter(|n| n.pubkey != caller.pubkey) {
            let live = nodes.iter().find(|n| n.pubkey == stored.pubkey);
            let report = live
                .map(|n| n.info.lock().unwrap().clone())
                .unwrap_or_default();
            network.peers.push(Peer {
                name: live.map_or(&stored.name, |n| &n.name).clone(),
                device: true,
                ip: stored.addr.map(addr_ip),
                online: live.is_some(),
                exit: live.is_some_and(|n| n.share.load(Ordering::Relaxed)),
                country: report.country,
                city: report.city,
                group: live.and_then(|n| n.group.clone()),
                version: live.map(|n| n.agent_version.clone()),
            });
        }
    }
    for runtime in hub.upstreams.lock().await.values() {
        let stored = runtime.stored.lock().unwrap().clone();
        let status = upstream_routing_status(runtime);
        let online = stored.enabled && matches!(status.as_str(), "healthy" | "degraded");
        let report = runtime.exit.lock().unwrap().clone();
        network.peers.push(Peer {
            name: stored.name,
            online,
            exit: true,
            country: report.country,
            city: report.city,
            group: stored.group,
            ..Default::default()
        });
    }
    network
        .peers
        .sort_by_key(|p| (!p.device, !p.online, p.name.to_lowercase()));
    Ok(network)
}

/// Can this exit relay UDP? External proxies and nodes older than v5 cannot.
pub(super) fn carries_udp(exit: &ExitSnap) -> bool {
    matches!(exit.dialer, ExitDialer::Node { protocol_version, .. } if protocol_version >= UDP_MIN_VERSION)
}
