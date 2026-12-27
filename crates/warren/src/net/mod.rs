//! The network interface: lets every program on this computer reach devices by
//! name, and sends all traffic through an exit when one is in use.
//!
//! Packets for 198.18.0.0/15 (devices and [`names`]) are routed to it, and with
//! an exit everything that isn't on the local network. TCP connections and UDP
//! datagrams are taken out of the packets here and carried over the link.

mod names;
mod packet;
mod tcp;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod system;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod system;
#[cfg(windows)]
#[path = "windows.rs"]
mod system;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[path = "other.rs"]
mod system;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tokio::io::{copy_bidirectional, split, AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout, Duration, Instant};
use warren_proto::{Exit, UdpDatagram};

use crate::egress::{self, Bypass};
use crate::ipc::Interface;
use crate::link::{self, LinkState};
use crate::peers::{ip_addr, RESOLVER};
use crate::router::{Router, Stream};
use crate::wire::{read_msg, write_msg};
use names::Names;
use packet::{Flow, Packet};
use system::System;
use tcp::Tcp;

/// Why a service that isn't the system's has no interface.
pub const NEEDS_ADMIN: &str = if cfg!(windows) {
    "the network interface needs administrator rights"
} else {
    "the network interface needs root"
};

const MTU: usize = 1500;
/// 198.18.0.0/15: stand-in addresses and devices.
const PREFIX: u8 = 15;

/// UDP conversations at once. Browsers open many; the least recently used goes.
const MAX_UDP: usize = 256;
const UDP_IDLE: Duration = Duration::from_secs(60);
/// How long to keep saying no before asking the hub again.
const UDP_REFUSED: Duration = Duration::from_secs(10);
/// Look for changes outside our control this often: the network this computer is
/// on, and its resolvers.
const UPKEEP: Duration = Duration::from_secs(5);
/// Ask the hub this often whether this device may still use the network.
const MEMBERSHIP: Duration = Duration::from_secs(60);
/// How long to wait before trying again after trouble with the interface.
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_secs(30);

/// Get ready for an interface, before anything connects. Says why there can't be
/// one.
pub fn prepare() -> Result<(), String> {
    system::check()?;
    // A crash may have left the system pointing at an interface that is gone.
    system::clean_up();
    bypass(false);
    Ok(())
}

fn bypass(exit: bool) {
    let interface = system::physical_interface();
    egress::set_bypass(Some(Bypass { exit, interface }));
}

/// Undo what the interface changed about this computer, for when the process that
/// did it is gone or about to be. Without rights there is nothing to undo.
pub fn clean_up() {
    if crate::service::is_admin() {
        system::clean_up();
    }
}

/// Exits carry IPv4, so while one is in use IPv6 must have no way out. The commands
/// that see to it can fail in silence, so ask the system what came of them.
fn check_ipv6(exit: bool) -> Result<()> {
    if exit && ipv6_gets_out() {
        anyhow::bail!("IPv6 would go around the exit, and could not be stopped from it");
    }
    Ok(())
}

/// Would a program's IPv6 traffic leave this computer?
pub fn ipv6_gets_out() -> bool {
    let from = std::net::UdpSocket::bind("[::]:0").and_then(|socket| {
        // This picks the way, and sends nothing.
        socket.connect("[2606:4700:4700::1111]:53")?;
        socket.local_addr()
    });
    // Our interface has a link-local address at most.
    from.is_ok_and(|from| match from.ip() {
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && !ip.is_loopback() && !ip.is_unspecified(),
        IpAddr::V4(_) => false,
    })
}

/// Run the interface for as long as this device is on a network. While all traffic
/// is to go through an exit it stays up without the hub too, so that traffic stops
/// instead of going around the exit. Reports how it goes through `state`, and hands
/// out this device's address to `remember` for that. Needs [`prepare`].
pub async fn run(
    router: Router,
    state: Arc<watch::Sender<Interface>>,
    remember: impl Fn(Ipv4Addr),
) {
    let mut wait = FIRST_RETRY;
    while let Some(ip) = usable_address(&router).await {
        remember(ip);
        let began = Instant::now();
        let reason = match serve(&router, ip, &state, &remember).await {
            Ok(()) => {
                state.send_replace(Interface::Off);
                continue;
            }
            Err(error) => format!("{error:#}"),
        };
        tracing::warn!(%reason, "network interface");
        state.send_replace(Interface::Unavailable { reason });
        // Something that passes shouldn't leave traffic without its exit for long.
        if began.elapsed() > LAST_RETRY {
            wait = FIRST_RETRY;
        }
        sleep(wait).await;
        wait = (wait * 2).min(LAST_RETRY);
    }
}

/// Wait until this device is online with an address and allowed to use it, or
/// has to keep traffic from going around its exit.
async fn usable_address(router: &Router) -> Option<Ipv4Addr> {
    let mut link = router.link.watch();
    let mut settings = router.settings();
    loop {
        let held = settings.borrow_and_update().exit_address();
        if held.is_some() {
            return held;
        }
        if *link.borrow_and_update() == LinkState::Online {
            if let Ok(network) = router.link.peers().await {
                if let Some(ip) = network.me.ip.filter(|_| network.me.access) {
                    return Some(ip);
                }
            }
        }
        // Not allowed (yet), or an older hub: someone may change either. Or the
        // connection was just ending, and the next one can come any moment.
        tokio::select! {
            changed = link.changed() => changed.ok()?,
            changed = settings.changed() => changed.ok()?,
            () = sleep(Duration::from_secs(15)) => {}
        }
    }
}

/// Take the interface down when dropped, whatever the reason.
struct Restore(System);
impl Drop for Restore {
    fn drop(&mut self) {
        self.0.stop();
        egress::set_resolvers(None);
        bypass(false);
    }
}

/// Bring the interface up and carry its traffic until `warren down`.
async fn serve(
    router: &Router,
    ip: Ipv4Addr,
    state: &watch::Sender<Interface>,
    remember: &impl Fn(Ipv4Addr),
) -> Result<()> {
    let (system, device) = System::start(ip)?;
    let mut system = Restore(system);
    egress::set_resolvers(Some(system::resolvers));
    let name = system.0.name().to_string();
    tracing::info!(%name, %ip, "network interface is up");

    let (sender, mut outgoing) = mpsc::channel::<Vec<u8>>(1024);
    let engine = Arc::new(Engine {
        router: router.clone(),
        ip,
        tcp: Tcp::new(MTU),
        names: Names::default(),
        udp: Mutex::new(HashMap::new()),
        dialing: Mutex::new(HashMap::new()),
        outgoing: sender,
    });

    let read = async {
        let mut packet = vec![0; MTU + 64];
        loop {
            let length = device.receive(&mut packet).await?;
            engine.take(&packet[..length]);
            // Everything that is already there, then answer it in one go.
            for _ in 0..64 {
                match device.try_receive(&mut packet) {
                    Some(length) => engine.take(&packet[..length?]),
                    None => break,
                }
            }
            flush(&engine, &device).await;
        }
    };
    let write = async {
        loop {
            tokio::select! {
                () = engine.tcp.ready() => {}
                packet = outgoing.recv() => match packet {
                    Some(packet) => give(&device, &packet).await,
                    None => return Ok(()),
                },
            }
            flush(&engine, &device).await;
        }
    };
    let steer = async {
        let mut settings = router.settings();
        let mut link = router.link.watch();
        let mut checked = Instant::now();
        loop {
            let exit = {
                let settings = settings.borrow_and_update();
                if !settings.up {
                    return Ok(());
                }
                settings.exit.is_some()
            };
            // The address belongs to one network; another gets a new interface.
            let news = link.has_changed().unwrap_or(false) || checked.elapsed() > MEMBERSHIP;
            if *link.borrow_and_update() == LinkState::Online && news {
                checked = Instant::now();
                if let Ok(network) = router.link.peers().await {
                    let me = &network.me;
                    if let Some(new) = me.ip.filter(|new| *new != ip) {
                        remember(new);
                        return Ok(());
                    }
                    if !exit && !(me.access && me.ip.is_some()) {
                        return Ok(());
                    }
                }
            }
            bypass(exit);
            system.0.direct(exit)?;
            report_on(state, &name);
            tokio::select! {
                changed = settings.changed() => if changed.is_err() { return Ok(()) },
                _ = link.changed() => {}
                () = sleep(UPKEEP) => {}
            }
        }
    };
    tokio::select! {
        result = read => result,
        result = write => result,
        result = steer => result,
        () = engine.expire_udp() => Ok(()),
    }
}

/// Say that the interface works. Not again when it was said already: everyone who
/// watches, like the menu, asks the hub for all devices when something changes.
fn report_on(state: &watch::Sender<Interface>, name: &str) {
    state.send_if_modified(|current| {
        let on = Interface::On { name: name.into() };
        std::mem::replace(current, on.clone()) != on
    });
}

/// Send the packets TCP has ready.
async fn flush(engine: &Engine, device: &system::Device) {
    loop {
        let packets = engine.tcp.poll();
        if packets.is_empty() {
            return;
        }
        for packet in packets {
            give(device, &packet).await;
        }
    }
}

/// Hand a packet to the system. One it doesn't take is lost, as on any network.
/// (If the interface is gone, reading from it says so.)
async fn give(device: &system::Device, packet: &[u8]) {
    if let Err(error) = device.send(packet).await {
        tracing::debug!(%error, "lost a packet");
    }
}

/// Turns packets into connections and back.
struct Engine {
    router: Router,
    ip: Ipv4Addr,
    tcp: Arc<Tcp>,
    names: Names,
    udp: Mutex<HashMap<Flow, UdpFlow>>,
    /// Connections being made, so a repeated first packet doesn't make another.
    dialing: Mutex<HashMap<Flow, ()>>,
    /// Packets other than TCP's, on their way to programs.
    outgoing: mpsc::Sender<Vec<u8>>,
}

/// A UDP conversation between a program and one address.
struct UdpFlow {
    /// None while refused.
    relay: Option<mpsc::Sender<Vec<u8>>>,
    used: Instant,
}

/// Where a packet's destination really is.
enum Target {
    /// The resolver this interface offers.
    Resolver,
    /// Another device, by its address.
    Device(Ipv4Addr),
    /// Anything else, by name if its address was a stand-in.
    Host(String),
    Nowhere,
}

impl Engine {
    fn target(&self, ip: Ipv4Addr) -> Target {
        if ip == RESOLVER {
            return Target::Resolver;
        }
        if ip_addr(ip).is_some() {
            return Target::Device(ip);
        }
        match self.names.name_of(ip) {
            Some(Some(name)) => Target::Host(name),
            Some(None) => Target::Nowhere,
            None => Target::Host(ip.to_string()),
        }
    }

    fn take(self: &Arc<Self>, bytes: &[u8]) {
        // What isn't IPv4 is dropped; with an exit, IPv6 is turned away sooner.
        let Some(packet) = Packet::parse(bytes) else {
            return;
        };
        if packet.dst.is_multicast() || packet.dst.is_broadcast() {
            return;
        }
        match packet.protocol {
            packet::TCP => self.take_tcp(&packet, bytes),
            packet::UDP => self.take_udp(&packet, bytes),
            packet::ICMP => self.take_ping(&packet),
            _ => {}
        }
    }

    fn take_tcp(self: &Arc<Self>, packet: &Packet, bytes: &[u8]) {
        let Some(flow) = packet.flow() else { return };
        if self.tcp.receive(&flow, bytes) || !packet.opens_tcp() {
            return;
        }
        if self.dialing.lock().unwrap().insert(flow, ()).is_some() {
            return;
        }
        let (engine, syn) = (self.clone(), bytes.to_vec());
        tokio::spawn(async move {
            let dialed = engine.dial(&flow).await;
            engine.dialing.lock().unwrap().remove(&flow);
            let mut target = match dialed {
                Ok(target) => target,
                Err(reason) => {
                    tracing::debug!(dst = %flow.dst, %reason, "could not connect");
                    return engine.tcp.refuse(syn);
                }
            };
            if let Ok(mut stream) = engine.tcp.accept(flow, syn) {
                let _ = copy_bidirectional(&mut stream, &mut target).await;
            }
        });
    }

    async fn dial(&self, flow: &Flow) -> Result<Stream, String> {
        let port = flow.dst.port();
        let exit = self.router.exit();
        match (self.target(*flow.dst.ip()), exit) {
            (Target::Resolver, exit) if port == 53 => {
                let resolver = names::tcp_resolver(exit.is_some()).ok_or("no resolver")?;
                self.reach(&resolver.ip().to_string(), port, exit).await
            }
            (Target::Device(ip), _) => self.router.through(&ip.to_string(), port, Exit::Any).await,
            (Target::Host(host), exit) => self.reach(&host, port, exit).await,
            (Target::Resolver | Target::Nowhere, _) => Err("nothing there".into()),
        }
    }

    /// Through the exit, or directly when a program still holds a stand-in
    /// address after the exit was turned off.
    async fn reach(&self, host: &str, port: u16, exit: Option<Exit>) -> Result<Stream, String> {
        match exit {
            Some(exit) => self.router.through(host, port, exit).await,
            None => self.router.directly(host, port).await,
        }
    }

    fn take_udp(self: &Arc<Self>, packet: &Packet, bytes: &[u8]) {
        let (Some(flow), Some(data)) = (packet.flow(), packet.udp_data()) else {
            return;
        };
        let target = self.target(packet.dst);
        if matches!(target, Target::Resolver) {
            if flow.dst.port() == 53 {
                self.take_query(flow, data.to_vec());
            } else {
                self.reply(packet::unreachable(bytes));
            }
            return;
        }
        let mut flows = self.udp.lock().unwrap();
        if let Some(known) = flows.get_mut(&flow) {
            match &known.relay {
                Some(relay) => {
                    known.used = Instant::now();
                    // A full queue drops, as UDP does.
                    let _ = relay.try_send(data.to_vec());
                    return;
                }
                None if known.used.elapsed() < UDP_REFUSED => {
                    drop(flows);
                    self.reply(packet::unreachable(bytes));
                    return;
                }
                None => {}
            }
        }
        if flows.len() >= MAX_UDP {
            if let Some(oldest) = flows.iter().min_by_key(|(_, f)| f.used).map(|(k, _)| *k) {
                flows.remove(&oldest);
            }
        }
        let (relay, queue) = mpsc::channel(256);
        let _ = relay.try_send(data.to_vec());
        let used = Instant::now();
        flows.insert(
            flow,
            UdpFlow {
                relay: Some(relay),
                used,
            },
        );
        drop(flows);
        let (engine, first) = (self.clone(), bytes.to_vec());
        tokio::spawn(async move {
            if let Err(reason) = engine.carry_udp(flow, target, queue).await {
                tracing::debug!(dst = %flow.dst, %reason, "no UDP");
                if let Some(known) = engine.udp.lock().unwrap().get_mut(&flow) {
                    known.relay = None;
                    known.used = Instant::now();
                }
                engine.reply(packet::unreachable(&first));
            }
        });
    }

    /// Carry one UDP conversation until it goes quiet.
    async fn carry_udp(
        &self,
        flow: Flow,
        target: Target,
        mut queue: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), String> {
        let (host, exit) = match target {
            Target::Device(ip) => ("localhost".to_string(), Exit::Device(ip.to_string())),
            Target::Host(host) => (host, self.router.exit().ok_or("no exit in use")?),
            Target::Resolver | Target::Nowhere => return Err("nothing there".into()),
        };
        let tunnel = self.router.link.udp(exit, flow.dst.port()).await?;
        relay(tunnel, &host, flow.dst.port(), &mut queue, |data| {
            if let Some(known) = self.udp.lock().unwrap().get_mut(&flow) {
                known.used = Instant::now();
            }
            // From the address the program knows, whichever one it was.
            let src = SocketAddrV4::new(*flow.dst.ip(), flow.dst.port());
            self.reply(packet::udp(src, flow.src, &data));
        })
        .await?;
        self.udp.lock().unwrap().remove(&flow);
        Ok(())
    }

    async fn expire_udp(&self) {
        loop {
            sleep(Duration::from_secs(15)).await;
            self.udp
                .lock()
                .unwrap()
                .retain(|_, flow| flow.used.elapsed() < UDP_IDLE);
        }
    }

    fn take_query(self: &Arc<Self>, flow: Flow, query: Vec<u8>) {
        let engine = self.clone();
        tokio::spawn(async move {
            if let Some(answer) = engine.names.answer(&engine.router, &query).await {
                engine.reply(packet::udp(flow.dst, flow.src, &answer));
            }
        });
    }

    /// Answer pings to devices that are online.
    fn take_ping(self: &Arc<Self>, packet: &Packet) {
        let (dst, Some(pong)) = (packet.dst, packet::pong(packet)) else {
            return;
        };
        if ip_addr(dst).is_none() {
            return;
        }
        let engine = self.clone();
        tokio::spawn(async move {
            let network = timeout(Duration::from_secs(5), engine.router.link.recent_peers()).await;
            let online = dst == RESOLVER
                || dst == engine.ip
                || matches!(network, Ok(Ok(network)) if network
                    .peers
                    .iter()
                    .any(|p| p.online && p.ip == Some(dst)));
            if online {
                engine.reply(Some(pong));
            }
        });
    }

    fn reply(&self, packet: Option<Vec<u8>>) {
        if let Some(packet) = packet {
            let _ = self.outgoing.try_send(packet);
        }
    }
}

/// Carry the datagrams of one conversation over a relay that was asked for, until
/// either end stops. An error is the hub's reason for refusing it.
///
/// Nothing waits for the hub's answer. If it refuses, what was sent is lost, as
/// datagrams are.
async fn relay(
    tunnel: impl AsyncRead + AsyncWrite,
    host: &str,
    port: u16,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    mut deliver: impl FnMut(Vec<u8>),
) -> Result<(), String> {
    let (mut from, mut to) = split(tunnel);
    let send = async {
        while let Some(data) = queue.recv().await {
            let datagram = UdpDatagram {
                host: host.to_string(),
                port,
                data,
            };
            if write_msg(&mut to, &datagram).await.is_err() {
                // The other half knows why.
                std::future::pending().await
            }
        }
    };
    let receive = async {
        link::answer(&mut from).await?;
        while let Ok(datagram) = read_msg::<_, UdpDatagram>(&mut from).await {
            deliver(datagram.data);
        }
        Ok(())
    };
    // Expiry drops the queue's sender, which ends `send`.
    tokio::select! {
        () = send => Ok(()),
        done = receive => done,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncWriteExt, DuplexStream};
    use warren_proto::ClientReply;

    use super::*;

    #[test]
    fn an_interface_that_stays_on_is_no_news() {
        let state = watch::Sender::new(Interface::Off);
        let mut watching = state.subscribe();
        report_on(&state, "warren0");
        assert!(watching.has_changed().unwrap());
        let on = Interface::On {
            name: "warren0".into(),
        };
        assert_eq!(*watching.borrow_and_update(), on);
        report_on(&state, "warren0");
        assert!(!watching.has_changed().unwrap());
        // On macOS a new one may have another name.
        report_on(&state, "utun5");
        assert!(watching.has_changed().unwrap());
        watching.borrow_and_update();
        state.send_replace(Interface::Off);
        report_on(&state, "utun5");
        assert!(watching.has_changed().unwrap());
    }

    /// A conversation that has already sent `sent`: the hub's end of its relay, and
    /// what comes back.
    #[allow(clippy::type_complexity)]
    fn conversation(
        sent: &[u8],
    ) -> (
        DuplexStream,
        mpsc::Sender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
        tokio::task::JoinHandle<Result<(), String>>,
    ) {
        let (tunnel, hub) = duplex(1 << 16);
        let (program, mut queue) = mpsc::channel(256);
        for n in sent {
            program.try_send(vec![*n]).unwrap();
        }
        let (deliver, delivered) = mpsc::unbounded_channel();
        let carried = tokio::spawn(async move {
            relay(tunnel, "a.example", 443, &mut queue, |data| {
                let _ = deliver.send(data);
            })
            .await
        });
        (hub, program, delivered, carried)
    }

    fn datagram(n: u8) -> UdpDatagram {
        UdpDatagram {
            host: "a.example".into(),
            port: 443,
            data: vec![n],
        }
    }

    #[tokio::test]
    async fn datagrams_dont_wait_for_the_hubs_answer() {
        let (mut hub, program, mut delivered, carried) = conversation(&[1, 2]);
        for n in [1, 2] {
            assert_eq!(
                read_msg::<_, UdpDatagram>(&mut hub).await.unwrap(),
                datagram(n)
            );
        }
        write_msg(&mut hub, &ClientReply::Ok).await.unwrap();
        program.send(vec![3]).await.unwrap();
        assert_eq!(
            read_msg::<_, UdpDatagram>(&mut hub).await.unwrap(),
            datagram(3)
        );
        write_msg(&mut hub, &datagram(9)).await.unwrap();
        assert_eq!(delivered.recv().await, Some(vec![9]));
        // Expired.
        drop(program);
        assert_eq!(carried.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn a_refusal_is_heard_whatever_was_sent() {
        // Also when the hub stops reading before it hangs up.
        for sent in [&[][..], &[1], &[1; 200]] {
            let (mut hub, program, _delivered, carried) = conversation(sent);
            let reason = "nobody is online".to_string();
            let refusal = ClientReply::Err {
                reason: reason.clone(),
            };
            write_msg(&mut hub, &refusal).await.unwrap();
            hub.shutdown().await.unwrap();
            drop(hub);
            let _ = program.try_send(vec![7]);
            assert_eq!(carried.await.unwrap(), Err(reason));
        }
    }

    #[tokio::test]
    async fn a_hub_that_goes_away_ends_the_conversation() {
        let (hub, _program, _delivered, carried) = conversation(&[1]);
        drop(hub);
        assert!(carried.await.unwrap().is_err());
        let (mut hub, _program, _delivered, carried) = conversation(&[1]);
        write_msg(&mut hub, &ClientReply::Ok).await.unwrap();
        drop(hub);
        assert_eq!(carried.await.unwrap(), Ok(()));
    }
}
