//! TCP connections arriving on the interface, as ordinary async streams.
//!
//! The kernel's TCP is on the other side of the interface, so this end needs one
//! too; smoltcp is it. A connection is not answered until the far end has been
//! reached: `accept` is only called then, and `refuse` otherwise, so programs
//! see "connection refused" where a plain proxy would have accepted and hung up.
//!
//! smoltcp goes through every socket it is given for each packet. A computer can
//! have hundreds of connections open, so each gets a set of its own, and only
//! those with something to do are looked at.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Instant;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as Time;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Duration;

use super::packet::Flow;

/// Per connection and direction. The other end is this computer's own kernel,
/// microseconds away, so this is plenty for any speed.
const BUFFER: usize = 128 * 1024;

pub struct Tcp {
    inner: Mutex<Inner>,
    /// Something changed that may need packets sent.
    changed: Notify,
}

struct Inner {
    iface: Interface,
    wire: Wire,
    connections: HashMap<Id, Connection>,
    flows: HashMap<Flow, Id>,
    next: Id,
    /// Connections with something to do, in turn.
    due: VecDeque<Id>,
    /// When others have something to do without a reason from outside.
    timers: BTreeSet<(Time, Id)>,
    epoch: Instant,
}

type Id = u64;

struct Connection {
    flow: Flow,
    /// Holds one socket.
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    /// Packets that arrived for it.
    incoming: VecDeque<Vec<u8>>,
    /// Is it among those that are `due`?
    due: bool,
    timer: Option<Time>,
    /// The stream is gone; what is left is to say goodbye.
    closing: bool,
}

impl Tcp {
    pub fn new(mtu: usize) -> Arc<Tcp> {
        let mut wire = Wire {
            mtu,
            incoming: VecDeque::new(),
            outgoing: VecDeque::new(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut wire, Time::ZERO);
        // Answer for every address: "any IP" accepts whatever is routed to one
        // of the interface's own, and the default route makes that everything.
        let own = Ipv4Address::new(0, 0, 0, 1);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(own), 0));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(own);
        iface.set_any_ip(true);
        Arc::new(Tcp {
            inner: Mutex::new(Inner {
                iface,
                wire,
                connections: HashMap::new(),
                flows: HashMap::new(),
                next: 0,
                due: VecDeque::new(),
                timers: BTreeSet::new(),
                epoch: Instant::now(),
            }),
            changed: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    /// Take in a packet of a connection that was accepted. False if it belongs
    /// to none; it is then up to the caller whether it starts one.
    pub fn receive(&self, flow: &Flow, packet: &[u8]) -> bool {
        let mut inner = self.lock();
        let Some(id) = inner.flows.get(flow).copied() else {
            return false;
        };
        let connection = inner.wake(id);
        connection.incoming.push_back(packet.to_vec());
        true
    }

    /// Complete the connection that `syn` opened.
    pub fn accept(self: &Arc<Self>, flow: Flow, syn: Vec<u8>) -> io::Result<TcpStream> {
        let mut inner = self.lock();
        let buffer = || tcp::SocketBuffer::new(vec![0; BUFFER]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_nagle_enabled(false);
        let local = IpEndpoint::new(IpAddress::Ipv4(*flow.dst.ip()), flow.dst.port());
        socket
            .listen(local)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        if inner.flows.contains_key(&flow) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        let id = inner.next;
        inner.next += 1;
        inner.flows.insert(flow, id);
        let connection = Connection {
            flow,
            sockets,
            handle,
            incoming: VecDeque::from([syn]),
            due: false,
            timer: None,
            closing: false,
        };
        inner.connections.insert(id, connection);
        inner.wake(id);
        drop(inner);
        self.changed.notify_one();
        Ok(TcpStream {
            tcp: self.clone(),
            id,
        })
    }

    /// Answer `syn` with "connection refused".
    pub fn refuse(&self, syn: Vec<u8>) {
        let mut inner = self.lock();
        // With nothing listening there, that is what the stack says by itself.
        inner.wire.incoming.push_back(syn);
        let now = inner.now();
        let Inner { iface, wire, .. } = &mut *inner;
        iface.poll(now, wire, &mut SocketSet::new([]));
        drop(inner);
        self.changed.notify_one();
    }

    /// Process what came in, and collect what has to go out.
    pub fn poll(&self) -> Vec<Vec<u8>> {
        let mut inner = self.lock();
        let now = inner.now();
        while let Some((at, id)) = inner.timers.first().copied() {
            if at > now {
                break;
            }
            inner.timers.pop_first();
            inner.wake(id).timer = None;
        }
        while inner.wire.outgoing.len() < MAX_OUTGOING {
            let Some(id) = inner.due.pop_front() else {
                break;
            };
            inner.poll(id, now);
        }
        inner.wire.outgoing.drain(..).collect()
    }

    /// Wait until [`Tcp::poll`] has something to do besides new packets.
    pub async fn ready(&self) {
        let delay = {
            let inner = self.lock();
            let now = inner.now();
            let first = inner.timers.first().map(|(at, _)| *at);
            if !inner.due.is_empty() || first.is_some_and(|at| at <= now) {
                return;
            }
            first.map(|at| at - now)
        };
        let timer = async {
            match delay {
                Some(delay) => {
                    tokio::time::sleep(Duration::from_micros(delay.total_micros())).await
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = self.changed.notified() => {}
            () = timer => {}
        }
    }
}

impl Inner {
    fn now(&self) -> Time {
        Time::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    fn socket(&mut self, id: Id) -> &mut tcp::Socket<'static> {
        self.connection(id).socket()
    }

    fn connection(&mut self, id: Id) -> &mut Connection {
        let known = self.connections.get_mut(&id);
        known.expect("remembered for as long as anyone has its id")
    }

    /// Give a connection its turn.
    fn wake(&mut self, id: Id) -> &mut Connection {
        if !std::mem::replace(&mut self.connection(id).due, true) {
            self.due.push_back(id);
        }
        self.connection(id)
    }

    /// Process what came in for a connection and collect what it has to send.
    fn poll(&mut self, id: Id, now: Time) {
        let Inner { iface, wire, .. } = self;
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        connection.due = false;
        std::mem::swap(&mut wire.incoming, &mut connection.incoming);
        iface.poll(now, wire, &mut connection.sockets);
        std::mem::swap(&mut wire.incoming, &mut connection.incoming);
        // At once if there was no room for all of it.
        let next = iface.poll_at(now, &connection.sockets);
        if let Some(at) = connection.timer.take() {
            self.timers.remove(&(at, id));
        }
        let state = connection.socket().state();
        let over = matches!(state, tcp::State::Closed | tcp::State::TimeWait);
        if connection.closing && over && next.is_none_or(|at| at > now) {
            self.flows.remove(&connection.flow);
            self.connections.remove(&id);
        } else if let Some(at) = next {
            connection.timer = Some(at);
            self.timers.insert((at, id));
        }
    }
}

impl Connection {
    fn socket(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(self.handle)
    }
}

/// One connection, from this computer to whatever it wanted to reach.
pub struct TcpStream {
    tcp: Arc<Tcp>,
    id: Id,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut inner = self.tcp.lock();
        let socket = inner.socket(self.id);
        if socket.can_recv() {
            let read = socket
                .recv_slice(buf.initialize_unfilled())
                .map_err(|_| io::ErrorKind::ConnectionReset)?;
            buf.advance(read);
            // There is room for more now.
            inner.wake(self.id);
            drop(inner);
            self.tcp.changed.notify_one();
            return Poll::Ready(Ok(()));
        }
        match socket.state() {
            // Before the handshake is done there is nothing to read yet.
            tcp::State::SynReceived | tcp::State::Listen => {}
            // Closed without a proper goodbye.
            tcp::State::Closed => return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            _ if !socket.may_recv() => return Poll::Ready(Ok(())),
            _ => {}
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut inner = self.tcp.lock();
        let socket = inner.socket(self.id);
        if socket.can_send() {
            let sent = socket
                .send_slice(data)
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            inner.wake(self.id);
            drop(inner);
            self.tcp.changed.notify_one();
            return Poll::Ready(Ok(sent));
        }
        let waiting = socket.may_send()
            || matches!(socket.state(), tcp::State::SynReceived | tcp::State::Listen);
        if !waiting {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.tcp.lock();
        inner.socket(self.id).close();
        inner.wake(self.id);
        drop(inner);
        self.tcp.changed.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut inner = self.tcp.lock();
        let socket = inner.socket(self.id);
        let new = matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived);
        // After a goodbye in both directions this lets it finish; otherwise the
        // other side has to learn that data was lost.
        if new || socket.may_recv() || socket.may_send() {
            socket.abort();
        }
        inner.wake(self.id).closing = true;
        drop(inner);
        self.tcp.changed.notify_one();
    }
}

/// The interface as smoltcp sees it: two queues of packets.
struct Wire {
    mtu: usize,
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}

/// Stop producing at this many unsent packets. The sockets keep the rest.
const MAX_OUTGOING: usize = 256;

impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Time) -> Option<(Rx, Tx<'_>)> {
        let packet = self.incoming.pop_front()?;
        Some((Rx(packet), Tx(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Time) -> Option<Tx<'_>> {
        (self.outgoing.len() < MAX_OUTGOING).then_some(Tx(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

struct Rx(Vec<u8>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::super::packet::Packet;
    use super::*;

    const SERVER: (Ipv4Addr, u16) = (Ipv4Addr::new(9, 9, 9, 9), 443);

    /// The computer's own TCP, at the other end of the interface.
    struct Kernel {
        iface: Interface,
        wire: Wire,
        sockets: SocketSet<'static>,
        began: Instant,
    }

    impl Kernel {
        fn new() -> Kernel {
            let mut wire = Wire {
                mtu: 1500,
                incoming: VecDeque::new(),
                outgoing: VecDeque::new(),
            };
            let config = Config::new(HardwareAddress::Ip);
            let mut iface = Interface::new(config, &mut wire, Time::ZERO);
            let own = Ipv4Address::new(198, 19, 0, 2);
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(own), 0));
            });
            Kernel {
                iface,
                wire,
                sockets: SocketSet::new(Vec::new()),
                began: Instant::now(),
            }
        }

        fn connect(&mut self, port: u16) -> SocketHandle {
            let buffer = || tcp::SocketBuffer::new(vec![0; 64 * 1024]);
            let handle = self.sockets.add(tcp::Socket::new(buffer(), buffer()));
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            let to = (IpAddress::Ipv4(SERVER.0), SERVER.1);
            socket.set_ack_delay(None);
            socket.connect(self.iface.context(), to, port).unwrap();
            handle
        }

        fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut(handle)
        }

        /// Send and take in what there is. Returns the packets for the interface.
        fn poll(&mut self) -> Vec<Vec<u8>> {
            let now = Time::from_micros(self.began.elapsed().as_micros() as i64);
            self.iface.poll(now, &mut self.wire, &mut self.sockets);
            self.wire.outgoing.drain(..).collect()
        }
    }

    fn flow(packet: &[u8]) -> Flow {
        Packet::parse(packet).unwrap().flow().unwrap()
    }

    /// Carry packets both ways until there are none. Returns those that belong to
    /// no connection.
    fn carry(kernel: &mut Kernel, tcp: &Tcp) -> Vec<Vec<u8>> {
        let mut unknown = Vec::new();
        loop {
            let sent = kernel.poll();
            let back = tcp.poll();
            if sent.is_empty() && back.is_empty() {
                return unknown;
            }
            kernel.wire.incoming.extend(back);
            for packet in sent {
                if !tcp.receive(&flow(&packet), &packet) {
                    unknown.push(packet);
                }
            }
        }
    }

    fn connect(kernel: &mut Kernel, tcp: &Arc<Tcp>, port: u16) -> (SocketHandle, TcpStream) {
        let handle = kernel.connect(port);
        let syn = carry(kernel, tcp).pop().unwrap();
        let stream = tcp.accept(flow(&syn), syn).unwrap();
        carry(kernel, tcp);
        assert_eq!(kernel.socket(handle).state(), tcp::State::Established);
        (handle, stream)
    }

    fn remembered(tcp: &Tcp) -> [usize; 4] {
        let inner = tcp.lock();
        let Inner { due, timers, .. } = &*inner;
        let (connections, flows) = (inner.connections.len(), inner.flows.len());
        [connections, flows, due.len(), timers.len()]
    }

    #[tokio::test]
    async fn connections_carry_their_own_data_and_are_forgotten() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let ports = 1000..1020;
        let mut open: Vec<_> = ports.map(|p| connect(&mut kernel, &tcp, p)).collect();
        for (n, (handle, stream)) in open.iter_mut().enumerate() {
            stream.write_all(&[n as u8; 5000]).await.unwrap();
            kernel.socket(*handle).send_slice(&[n as u8; 3000]).unwrap();
            kernel.socket(*handle).close();
        }
        carry(&mut kernel, &tcp);
        for (n, (handle, stream)) in open.iter_mut().enumerate() {
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await.unwrap();
            assert_eq!(all, [n as u8; 3000]);
            let mut all = [0; 6000];
            let read = kernel.socket(*handle).recv_slice(&mut all).unwrap();
            assert_eq!(all[..read], [n as u8; 5000]);
            // This side can go on after the other said goodbye.
            stream.write_all(b"last").await.unwrap();
            stream.shutdown().await.unwrap();
        }
        carry(&mut kernel, &tcp);
        for (handle, _) in &open {
            let mut last = [0; 10];
            assert_eq!(kernel.socket(*handle).recv_slice(&mut last), Ok(4));
            assert_eq!(kernel.socket(*handle).state(), tcp::State::TimeWait);
        }
        drop(open);
        carry(&mut kernel, &tcp);
        assert_eq!(remembered(&tcp), [0; 4]);
    }

    #[tokio::test]
    async fn more_than_fits_at_once_arrives_and_nobody_waits_for_ever() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let ports = 1000..1010;
        let mut open: Vec<_> = ports.map(|p| connect(&mut kernel, &tcp, p)).collect();
        // Far more packets than may wait to be sent.
        for (_, stream) in &mut open {
            assert_eq!(stream.write(&[7; 2 * BUFFER]).await.unwrap(), BUFFER);
        }
        let first = tcp.poll();
        assert!((MAX_OUTGOING..2 * MAX_OUTGOING).contains(&first.len()));
        timeout(Duration::ZERO, tcp.ready()).await.unwrap();
        kernel.wire.incoming.extend(first);
        for (handle, _) in &open {
            let mut got = 0;
            while got < BUFFER {
                carry(&mut kernel, &tcp);
                let socket = kernel.socket(*handle);
                got += socket.recv(|data| (data.len(), data.len())).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_lost_packet_is_sent_again_without_a_reason_from_outside() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let _others: Vec<_> = (1..50).map(|p| connect(&mut kernel, &tcp, p)).collect();
        let (handle, mut stream) = connect(&mut kernel, &tcp, 1000);
        stream.write_all(b"hello").await.unwrap();
        assert_eq!(tcp.poll().len(), 1); // lost
        let again = async {
            loop {
                tcp.ready().await;
                let packets = tcp.poll();
                if !packets.is_empty() {
                    return packets;
                }
            }
        };
        let again = timeout(Duration::from_secs(5), again).await.unwrap();
        kernel.wire.incoming.extend(again);
        carry(&mut kernel, &tcp);
        let mut got = [0; 9];
        assert_eq!(kernel.socket(handle).recv_slice(&mut got), Ok(5));
    }

    #[tokio::test]
    async fn what_ends_badly_is_told_and_forgotten() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        // Nobody there.
        let refused = kernel.connect(1000);
        let syn = carry(&mut kernel, &tcp).pop().unwrap();
        tcp.refuse(syn);
        carry(&mut kernel, &tcp);
        assert_eq!(kernel.socket(refused).state(), tcp::State::Closed);
        // Given up here, open or not quite.
        let (dropped, stream) = connect(&mut kernel, &tcp, 1001);
        drop(stream);
        let early = kernel.connect(1002);
        let syn = carry(&mut kernel, &tcp).pop().unwrap();
        drop(tcp.accept(flow(&syn), syn).unwrap());
        carry(&mut kernel, &tcp);
        assert_eq!(kernel.socket(dropped).state(), tcp::State::Closed);
        assert_eq!(kernel.socket(early).state(), tcp::State::Closed);
        // Given up there.
        let (handle, mut stream) = connect(&mut kernel, &tcp, 1003);
        kernel.socket(handle).abort();
        carry(&mut kernel, &tcp);
        assert!(stream.read(&mut [0]).await.is_err());
        drop(stream);
        carry(&mut kernel, &tcp);
        assert_eq!(remembered(&tcp), [0; 4]);
    }

    #[tokio::test]
    async fn an_idle_connection_costs_the_others_nothing() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let _idle: Vec<_> = (1..200).map(|p| connect(&mut kernel, &tcp, p)).collect();
        let (_, mut stream) = connect(&mut kernel, &tcp, 1000);
        assert_eq!(remembered(&tcp)[2..], [0, 0], "someone is still busy");
        stream.write_all(b"hello").await.unwrap();
        assert_eq!(remembered(&tcp)[2..], [1, 0]);
    }
}
