//! Requests a device makes for itself: connect somewhere, reach another device
//! by name, or list who is on the network.
//!
//! They arrive as extra streams on the link the device already holds, so the
//! device is known by its key and needs no proxy password. What it may do is
//! decided by its `access` setting, read from the store on every request so that
//! switching it off takes effect at once.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use serde::ser::{Serialize, SerializeMap, Serializer};
use tokio::io::AsyncReadExt;
use tokio::time::{timeout, Duration};
use warren_proto::{ClientReply, ClientReq, Exit, NodeId, SELF_HOST};

use super::pool::{Through, Wanted, Which};
use super::{
    upstream_routing_status, ExitDialer, ExitId, ExitSnap, For, Hub, NodeEntry, UDP_MIN_VERSION,
};
use crate::countries::Country;
use crate::mux::{MuxStream, Places};
use crate::peers::{self, addr_ip, device_ref, DeviceRef, Me, Network, Peer};
use crate::splice;
use crate::wire::{write_msg, MAX_FRAME};

/// Give up on the reply to a device after this long, so one that stopped reading
/// cannot hold a task.
const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// The longest list of the network that goes into one message, whose own fields
/// take a few bytes.
const MAX_LIST: usize = MAX_FRAME - 64;

/// Connections one device may be waiting for at once. A program that tries many
/// addresses where nobody answers, such as a port scanner, must leave its exit
/// room for others: that one tries each for 10 s, and most systems let it open
/// 1,024 files. One over the limit is refused: if it waited, all those after it
/// would too.
pub(super) const MAX_DIALS: usize = 768;

/// The device a stream came from.
pub(super) struct Caller {
    pub pubkey: String,
    pub id: NodeId,
    pub name: String,
    dials: Places,
    paused: splice::Paused,
}

impl Caller {
    pub fn new(pubkey: String, id: NodeId, name: String) -> Self {
        Caller {
            pubkey,
            id,
            name,
            dials: Places::new(MAX_DIALS),
            paused: splice::Paused::default(),
        }
    }
}

pub(super) async fn serve(
    req: ClientReq,
    mut stream: MuxStream,
    caller: &Caller,
    hub: &Arc<Hub>,
) -> Result<()> {
    match &req {
        ClientReq::Peers => {
            let json = to_json(network(hub, caller).await?, MAX_LIST)?;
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
            .map(|d| (Through::This(d), SELF_HOST)),
        (Exit::Device(name), None) => find_device(hub, &named(name))
            .await
            .map(|d| (Through::This(d), SELF_HOST)),
        _ => exits(&exit, caller).map(|exits| (Through::Best(exits), host.as_str())),
    };
    let connected = match target {
        Ok((from, host)) => match caller.dials.take(port) {
            Some(_dial) => hub.connect_via(from, host, port, For::Device).await,
            None => Err("this device is waiting for too many connections already".into()),
        },
        Err(reason) => Err(reason),
    };
    let mut connected = match connected {
        Ok(connected) => connected,
        Err(reason) => return reply(&mut stream, ClientReply::Err { reason }).await,
    };
    reply(&mut stream, ClientReply::Ok).await?;
    if let Ok((a, b)) = splice::serve(&mut stream, &mut connected.stream, &caller.paused).await {
        hub.add_exit_bytes(&connected.exit, "", a + b).await;
    }
    Ok(())
}

async fn udp(exit: Exit, mut stream: MuxStream, caller: &Caller, hub: &Arc<Hub>) -> Result<()> {
    let candidates = match &exit {
        Exit::Device(name) => find_device(hub, &named(name)).await.map(Through::This),
        _ => exits(&exit, caller).map(Through::Best),
    };
    let opened = match candidates {
        Ok(from) => hub.open_udp(from, For::Device).await,
        Err(reason) => Err(reason),
    };
    match opened {
        Ok(mut relay) => {
            reply(&mut stream, ClientReply::Ok).await?;
            // Both ends speak UdpDatagram frames, so the hub only copies.
            if let Ok((a, b)) = splice::serve(&mut stream, &mut relay.stream, &caller.paused).await
            {
                hub.add_exit_bytes(&relay.exit, "", a + b).await;
            }
            Ok(())
        }
        Err(reason) => reply(&mut stream, ClientReply::Err { reason }).await,
    }
}

/// The exits a request may use, never the device that asked. Devices are
/// authenticated by their key, so external proxies are allowed.
fn exits(exit: &Exit, caller: &Caller) -> Result<Wanted, String> {
    let (which, nobody) = match exit {
        Exit::Any => (Which::Any, "no other device is online".to_string()),
        Exit::Name(name) => (Which::Named(name.clone()), format!("{name} is offline")),
        Exit::Region(c) => (
            Which::Region(Country::new(c)),
            format!("no device in {c} is online"),
        ),
        Exit::Group(g) => (
            Which::Group(g.clone()),
            format!("no device in group {g} is online"),
        ),
        Exit::Device(name) => return Err(format!("{name} is a device, not an exit")),
    };
    Ok(Wanted {
        not: Some(caller.id.clone()),
        nobody,
        ..Wanted::all(which)
    })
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
            load: self.load.clone(),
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
    let known = hub.store.devices().unwrap_or_default();
    let meant = known.find(device);
    if let Some(meant) = meant {
        let nodes = hub.nodes.lock().await;
        if let Some(node) = nodes.iter().find(|n| n.pubkey == meant.pubkey) {
            return Ok(node.snap());
        }
    }
    Err(match (meant, device) {
        (Some(node), _) => format!("{} is offline", node.name),
        (None, DeviceRef::Label(label)) => format!("no device called '{label}'"),
        (None, DeviceRef::Addr(addr)) => format!("no device at {}", addr_ip(*addr)),
    })
}

/// The network as this device may see it. One that only shares its connection
/// learns nothing about the others.
async fn network(hub: &Hub, caller: &Caller) -> Result<Network> {
    let known = hub.store.devices()?;
    let me = known.all.iter().find(|n| n.pubkey == caller.pubkey);
    let (dashboard_url, dashboard_port) = hub.dashboard.clone();
    let mut network = Network {
        hub_version: env!("CARGO_PKG_VERSION").to_string(),
        dashboard_url,
        dashboard_port,
        me: Me {
            name: caller.name.clone(),
            ip: me.and_then(|n| n.addr).map(addr_ip),
            access: me.is_some_and(|n| n.access),
        },
        ..Default::default()
    };
    if !network.me.access {
        return Ok(network);
    }
    {
        let nodes = hub.nodes.lock().await;
        let connected: HashMap<&str, _> = nodes.iter().map(|n| (n.pubkey.as_str(), n)).collect();
        for stored in known.all.iter().filter(|n| n.pubkey != caller.pubkey) {
            let live = connected.get(stored.pubkey.as_str());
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
    network.peers.sort_by_cached_key(in_order);
    Ok(network)
}

/// Devices before external proxies, what is online before what isn't.
fn in_order(peer: &Peer) -> (bool, bool, String) {
    (!peer.device, !peer.online, peer.name.to_lowercase())
}

/// The list as it is sent, in at most `room` bytes. One that is too long keeps
/// the devices first (online before offline), then one external proxy for each
/// country and group, then as many others as there is room for.
///
/// Devices look up names, countries and groups in it, and their own address, so
/// one that got no list at all could use none of the network.
fn to_json(mut network: Network, room: usize) -> Result<String> {
    let json = serde_json::to_string(&Sent(&network))?;
    if json.len() <= room {
        return Ok(json);
    }
    let all = network.peers.len();
    let mut seen = HashSet::new();
    let mut is_a_choice = |peer: &Peer| {
        let country = peer.country.clone().map(|name| ("country", name));
        let group = peer.group.clone().map(|name| ("group", name));
        let names = country.into_iter().chain(group).filter(|_| peer.exit);
        names.fold(false, |new, name| seen.insert(name) | new)
    };
    let mut peers: Vec<(bool, Peer)> = std::mem::take(&mut network.peers)
        .into_iter()
        .map(|peer| (peer.device | is_a_choice(&peer), peer))
        .collect();
    peers.sort_by_key(|(first, _)| !first);
    network.left_out = all;
    let mut left = room.saturating_sub(serde_json::to_string(&Sent(&network))?.len());
    for (_, mut peer) in peers {
        // Nothing depends on these.
        (peer.city, peer.version) = (None, None);
        // And the comma.
        let size = serde_json::to_string(&SentPeer(&peer))?.len() + 1;
        if size > left {
            break;
        }
        left -= size;
        network.peers.push(peer);
    }
    network.left_out = all - network.peers.len();
    network.peers.sort_by_cached_key(in_order);
    Ok(serde_json::to_string(&Sent(&network))?)
}

/// The list without what is empty, zero or false, which is what a device takes a
/// missing field for. Every version that asks for the list does. The types' own
/// form has all fields, for `warren status --json`.
struct Sent<'a>(&'a Network);
struct SentPeer<'a>(&'a Peer);

fn put<M: SerializeMap, T: Serialize + Default + PartialEq>(
    map: &mut M,
    key: &'static str,
    value: &T,
) -> Result<(), M::Error> {
    if *value == T::default() {
        return Ok(());
    }
    map.serialize_entry(key, value)
}

impl Serialize for Sent<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Named one by one, so that a new field can't be forgotten here.
        let Network {
            hub_version,
            me,
            peers,
            left_out,
            dashboard_url,
            dashboard_port,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        put(&mut map, "hub_version", hub_version)?;
        put(&mut map, "me", me)?;
        map.serialize_entry("peers", &Each(peers))?;
        put(&mut map, "left_out", left_out)?;
        put(&mut map, "dashboard_url", dashboard_url)?;
        put(&mut map, "dashboard_port", dashboard_port)?;
        map.end()
    }
}

struct Each<'a>(&'a [Peer]);
impl Serialize for Each<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(SentPeer))
    }
}

impl Serialize for SentPeer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Peer {
            name,
            device,
            ip,
            online,
            exit,
            country,
            city,
            group,
            version,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        put(&mut map, "name", name)?;
        put(&mut map, "device", device)?;
        put(&mut map, "ip", ip)?;
        put(&mut map, "online", online)?;
        put(&mut map, "exit", exit)?;
        put(&mut map, "country", country)?;
        put(&mut map, "city", city)?;
        put(&mut map, "group", group)?;
        put(&mut map, "version", version)?;
        map.end()
    }
}

/// Can this exit relay UDP? External proxies and nodes older than v5 cannot.
pub(super) fn carries_udp(exit: &ExitSnap) -> bool {
    matches!(exit.dialer, ExitDialer::Node { protocol_version, .. } if protocol_version >= UDP_MIN_VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use warren_proto::Exit;

    fn device(n: usize, online: bool) -> Peer {
        Peer {
            name: format!("device-{n}"),
            device: true,
            ip: Some(addr_ip(n as u16 + 2)),
            online,
            exit: online,
            country: online.then(|| "Indonesia".into()),
            city: online.then(|| "Bandung".into()),
            version: online.then(|| "0.7.0".into()),
            group: None,
        }
    }

    /// Country 7 and group 7 are only in the last proxies.
    fn proxy(n: usize, of: usize) -> Peer {
        let rare = if n + 3 > of { 7 } else { n % 7 };
        Peer {
            name: format!("http-203-0-{}-{}-8080", n / 250, n % 250),
            online: true,
            exit: true,
            country: Some(format!("Country{rare}")),
            city: Some("Some City".into()),
            group: Some(format!("group{rare}")),
            ..Default::default()
        }
    }

    fn network(devices: usize, proxies: usize) -> Network {
        let mut network = Network {
            hub_version: "0.7.0".into(),
            dashboard_port: Some(9000),
            ..Default::default()
        };
        network.me.access = true;
        network.me.ip = Some(addr_ip(60000));
        // Every other device is offline.
        network.peers = (0..devices).map(|n| device(n, n % 2 == 0)).collect();
        network
            .peers
            .extend((0..proxies).map(|n| proxy(n, proxies)));
        // One that doesn't share is no way to leave through its country.
        if let Some(peer) = network.peers.first_mut() {
            (peer.exit, peer.country) = (false, Some("Country7".into()));
        }
        network.peers.sort_by_cached_key(in_order);
        network
    }

    fn received(json: &str) -> Network {
        // As a device gets it.
        let reply = warren_proto::encode(&ClientReply::Peers { json: json.into() });
        assert!(reply.len() <= MAX_FRAME, "{} bytes", reply.len());
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn a_list_that_fits_is_all_there() {
        let sent = network(20, 100);
        assert_eq!(received(&to_json(sent.clone(), MAX_LIST).unwrap()), sent);
        assert_eq!(
            received(&to_json(Network::default(), MAX_LIST).unwrap()),
            Network::default()
        );
    }

    #[test]
    fn a_list_that_is_too_long_keeps_what_devices_need() {
        let sent = network(3000, 20_000);
        let got = received(&to_json(sent.clone(), MAX_LIST).unwrap());
        assert_eq!(got.me, sent.me);
        assert!(got.left_out > 0);
        assert_eq!(got.peers.len() + got.left_out, sent.peers.len());
        // Every device, with all that names and pings need.
        for (got, sent) in got.peers.iter().zip(&sent.peers).take(3000) {
            assert!(got.device);
            assert_eq!(
                (&got.name, got.ip, got.online, got.exit, &got.country),
                (&sent.name, sent.ip, sent.online, sent.exit, &sent.country)
            );
        }
        // Every country and group can still be chosen.
        for n in 0..=7 {
            let country = format!("Country{n}");
            assert_eq!(got.find_exit(&country), Ok(Exit::Region(country)));
            let group = format!("group{n}");
            assert_eq!(got.find_exit(&group), Ok(Exit::Group(group)));
        }
        let missing = got.find_exit("http-203-0-79-9-8080").unwrap_err();
        assert!(missing.contains("too long"), "{missing}");
        // And there is little room left over.
        let json = to_json(sent, MAX_LIST).unwrap();
        assert!(json.len() > MAX_LIST - 200, "{} bytes", json.len());
    }

    #[test]
    fn when_not_even_the_devices_fit_the_ones_online_come_first() {
        let sent = network(30_000, 100);
        let got = received(&to_json(sent, MAX_LIST).unwrap());
        assert!(got.peers.iter().all(|peer| peer.device && peer.online));
        assert_eq!(got.peers.len() + got.left_out, 30_100);
        assert!(got.me.ip.is_some());
    }
}
