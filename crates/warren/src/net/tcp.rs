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

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as Time;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

use super::packet::Flow;

/// Per connection and direction. The other end is this computer's own kernel,
/// microseconds away, so this is plenty for any speed.
const BUFFER: usize = 128 * 1024;

/// How often to ask a program for room that doesn't answer. It is on this computer,
/// so once is nearly always enough.
const ASK_AGAIN: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(1);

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
    /// Nothing more will be written; a goodbye is still to be sent.
    finished: bool,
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
            finished: false,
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
        if connection.rests() {
            return;
        }
        if !connection.incoming.is_empty() {
            connection.socket().set_keep_alive(None);
        }
        std::mem::swap(&mut wire.incoming, &mut connection.incoming);
        connection.say_goodbye();
        iface.poll(now, wire, &mut connection.sockets);
        if connection.say_goodbye() {
            iface.poll(now, wire, &mut connection.sockets);
        }
        std::mem::swap(&mut wire.incoming, &mut connection.incoming);
        // At once if there was no room for all of it.
        let mut next = iface.poll_at(now, &connection.sockets);
        if next.is_none() && connection.waits_for_room() {
            connection.socket().set_keep_alive(Some(ASK_AGAIN));
            next = iface.poll_at(now, &connection.sockets);
        }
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

    /// Said goodbye on both sides, but someone may still want to read. After ten
    /// seconds smoltcp would throw away what they haven't.
    fn rests(&mut self) -> bool {
        let over = self.socket().state() == tcp::State::TimeWait;
        over && !self.closing && self.incoming.is_empty()
    }

    /// There is something to send, but the program has no room. If smoltcp has no time
    /// either at which to try again, both sides would wait for ever:
    ///
    /// Linux drops what doesn't fit and answers that there is no room. It doesn't note
    /// that, and says nothing once there is. smoltcp 0.14.0 plans to ask again only if
    /// nothing was under way when it heard. If something was, that is what it waits
    /// for, and when it was lost, it finds that there is no room and plans nothing.
    ///
    /// Asking to keep the connection alive always gets an answer, with the room there
    /// really is. After that, smoltcp goes on by itself.
    fn waits_for_room(&mut self) -> bool {
        let socket = self.socket();
        socket.is_active() && socket.send_queue() > 0
    }

    /// Send the goodbye once it is time for it. True if that was now.
    ///
    /// Usually that is at once, behind the last data. But when the program said
    /// goodbye first, smoltcp would from then on not hear that the program has room
    /// again, and what is left to send could wait for seconds. So all of it has to
    /// have arrived before.
    fn say_goodbye(&mut self) -> bool {
        let socket = self.socket();
        let early = match socket.state() {
            // The handshake comes first.
            tcp::State::Listen | tcp::State::SynReceived => true,
            tcp::State::CloseWait => socket.send_queue() > 0,
            _ => false,
        };
        let now = self.finished && !early;
        if now {
            self.finished = false;
            self.socket().close();
        }
        now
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
            _ if socket.may_recv() => {}
            _ => {
                return Poll::Ready(match socket.peek(1) {
                    // The program said goodbye, however long ago.
                    Err(tcp::RecvError::Finished) => Ok(()),
                    _ => Err(io::ErrorKind::ConnectionReset.into()),
                });
            }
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
        if inner.connection(self.id).finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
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
        inner.wake(self.id).finished = true;
        drop(inner);
        self.tcp.changed.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut inner = self.tcp.lock();
        let finished = inner.connection(self.id).finished;
        let socket = inner.socket(self.id);
        let new = matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived);
        // After a goodbye in both directions this lets it finish; otherwise the
        // other side has to learn that data was lost.
        if new || socket.may_recv() || (socket.may_send() && !finished) {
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

    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use smoltcp::wire::{Ipv4Packet, TcpPacket};
    use tokio::io::{split, AsyncReadExt, AsyncWriteExt};
    use tokio::task::{yield_now, JoinHandle};
    use tokio::time::{advance, sleep, timeout};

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

    /// Linux drops what doesn't fit into a program's buffer and answers that there is
    /// no room. It doesn't note that it said so, and says nothing more once there is.
    fn no_room(packet: &[u8]) -> Vec<u8> {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        let sent = TcpPacket::new_checked(ip.payload()).unwrap();
        let (from, to) = (ip.dst_addr(), ip.src_addr());
        let length = ip.header_len() + sent.header_len();
        let mut answer = packet[..length.into()].to_vec();
        let mut ip = Ipv4Packet::new_unchecked(&mut answer);
        ip.set_total_len(length.into());
        ip.set_src_addr(from);
        ip.set_dst_addr(to);
        ip.fill_checksum();
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(sent.dst_port());
        tcp.set_dst_port(sent.src_port());
        tcp.set_seq_number(sent.ack_number());
        tcp.set_ack_number(sent.seq_number());
        tcp.set_psh(false);
        tcp.set_window_len(0);
        tcp.fill_checksum(&from.into(), &to.into());
        answer
    }

    #[tokio::test(start_paused = true)]
    async fn a_program_that_had_no_room_is_asked_again() {
        // Says so once or more often, still has none for a while, and with a goodbye
        // to come after the data, from this side or from both.
        for (answers, full_for, goodbyes) in [
            (1, 0, 0),
            (2, 0, 0),
            (5, 0, 0),
            (1, 10, 0),
            (3, 0, 1),
            (1, 3, 1),
            (1, 0, 2),
        ] {
            let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
            let (handle, mut stream) = connect(&mut kernel, &tcp, 1000);
            // How long a packet takes is known by now.
            stream.write_all(&[7; 1000]).await.unwrap();
            carry(&mut kernel, &tcp);
            if goodbyes == 2 {
                kernel.socket(handle).close();
                carry(&mut kernel, &tcp);
            }
            stream.write_all(&[7; 20_000]).await.unwrap();
            let dropped = tcp.poll();
            for _ in 0..answers {
                let answer = no_room(&dropped[0]);
                assert!(tcp.receive(&flow(&answer), &answer));
            }
            if goodbyes > 0 {
                stream.shutdown().await.unwrap();
            }
            let room = Instant::now() + Duration::from_secs(full_for);
            let mut got = 0;
            let all = async {
                while got < 21_000 {
                    tcp.ready().await;
                    for packet in tcp.poll() {
                        if Instant::now() < room {
                            let answer = no_room(&dropped[0]);
                            assert!(tcp.receive(&flow(&answer), &answer));
                        } else {
                            kernel.wire.incoming.push_back(packet);
                        }
                    }
                    if Instant::now() >= room {
                        carry(&mut kernel, &tcp);
                        let socket = kernel.socket(handle);
                        got += socket.recv(|data| (data.len(), data.len())).unwrap();
                    }
                }
            };
            let began = Instant::now();
            let arrived = timeout(Duration::from_secs(300), all).await.is_ok();
            let case = format!("{answers} answers, full for {full_for} s, {goodbyes} goodbyes");
            assert!(arrived, "stuck after {got} bytes: {case}");
            // Not much later than there was room.
            let late = began.elapsed().as_secs() - full_for;
            assert!(late <= full_for + 1, "{late} s late: {case}");
            // And then nobody is busy any more.
            carry(&mut kernel, &tcp);
            if goodbyes == 0 {
                assert_eq!(remembered(&tcp)[2..], [0, 0], "{case}");
            }
        }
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

    #[tokio::test(start_paused = true)]
    async fn a_program_that_said_goodbye_can_read_the_answer_late() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let (handle, mut stream) = connect(&mut kernel, &tcp, 1000);
        kernel.socket(handle).close();
        carry(&mut kernel, &tcp);
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        // More than the program has room for.
        stream.write_all(&[7; 100_000]).await.unwrap();
        stream.shutdown().await.unwrap();
        assert!(stream.write(&[7]).await.is_err());
        drop(stream);
        for _ in 0..20 {
            advance(Duration::from_secs(1)).await;
            carry(&mut kernel, &tcp);
        }
        // Once it reads, everything comes without another wait.
        let mut got = 0;
        while kernel.socket(handle).may_recv() {
            got += kernel
                .socket(handle)
                .recv(|data| (data.len(), data.len()))
                .unwrap();
            carry(&mut kernel, &tcp);
            assert!(
                got == 100_000 || kernel.socket(handle).can_recv(),
                "stuck at {got}"
            );
        }
        assert_eq!(got, 100_000);
        assert_eq!(remembered(&tcp), [0; 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_read_late_ends_as_it_was_sent() {
        for goodbye in [true, false] {
            let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
            let (handle, mut stream) = connect(&mut kernel, &tcp, 1000);
            stream.shutdown().await.unwrap();
            carry(&mut kernel, &tcp);
            kernel.socket(handle).send_slice(b"hello").unwrap();
            if goodbye {
                kernel.socket(handle).close();
            }
            carry(&mut kernel, &tcp);
            if !goodbye {
                kernel.socket(handle).abort();
                carry(&mut kernel, &tcp);
            }
            // Long enough for smoltcp to forget it.
            for _ in 0..30 {
                advance(Duration::from_secs(1)).await;
                tcp.poll();
            }
            let mut all = Vec::new();
            let read = stream.read_to_end(&mut all).await;
            assert_eq!(read.is_ok(), goodbye, "{read:?}");
            assert!(!goodbye || all == b"hello");
        }
    }

    #[tokio::test]
    async fn a_goodbye_at_once_is_no_refusal() {
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let handle = kernel.connect(1000);
        let syn = carry(&mut kernel, &tcp).pop().unwrap();
        let mut stream = tcp.accept(flow(&syn), syn).unwrap();
        stream.shutdown().await.unwrap();
        carry(&mut kernel, &tcp);
        assert_eq!(kernel.socket(handle).state(), tcp::State::CloseWait);
        kernel.socket(handle).send_slice(b"hello").unwrap();
        kernel.socket(handle).close();
        carry(&mut kernel, &tcp);
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"hello");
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

    /// Nobody may have something to do and neither a turn nor a timer for it.
    fn check_turns(tcp: &Tcp) {
        let mut inner = tcp.lock();
        let now = inner.now();
        let Inner {
            iface,
            connections,
            due,
            timers,
            ..
        } = &mut *inner;
        let waiting = connections.values().filter(|c| c.due).count();
        assert_eq!(due.len(), waiting);
        assert!(due.iter().all(|id| connections[id].due));
        let timed = connections.values().filter(|c| c.timer.is_some()).count();
        assert_eq!(timers.len(), timed);
        for (id, connection) in connections.iter_mut().filter(|(_, c)| !c.due) {
            assert!(connection.incoming.is_empty(), "{id} has packets waiting");
            if connection.rests() {
                continue;
            }
            let next = iface.poll_at(now, &connection.sockets);
            assert!(next.is_some() || !connection.waits_for_room());
            if let Some(at) = next {
                let timer = connection.timer.expect("no timer");
                assert!(timer <= at, "{id} is late: {timer} instead of {at}");
                assert!(timers.contains(&(timer, *id)));
            }
        }
    }

    /// The nth byte of what a connection carries.
    fn byte(port: u16, n: usize) -> u8 {
        (n as u32 * 31 + n as u32 / 251 + u32::from(port)) as u8
    }

    fn bytes(port: u16, from: usize, to: usize) -> Vec<u8> {
        (from..to).map(|n| byte(port, n)).collect()
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ending {
        /// The program closes its side first, and is answered after that.
        Program,
        /// The other end does, and the program goes on sending.
        Server,
        Both,
        /// This end is dropped with data under way.
        Dropped,
        /// The program gives up with data under way.
        Reset,
    }

    /// What is behind an accepted connection: sends and reads `size` bytes.
    async fn server(stream: TcpStream, port: u16, size: usize, ending: Ending) -> bool {
        let (mut from, mut to) = split(stream);
        let answer = bytes(port, 0, size);
        // Some read late, when there is no more room.
        sleep(Duration::from_millis(u64::from(port % 3) * 500)).await;
        let send = async {
            let sent = to.write_all(&answer).await;
            sent.and(to.shutdown().await).is_ok()
        };
        let mut all = Vec::new();
        match ending {
            Ending::Program => {
                from.read_to_end(&mut all).await.is_ok() && send.await && all == answer
            }
            Ending::Server => {
                send.await && from.read_to_end(&mut all).await.is_ok() && all == answer
            }
            Ending::Both => {
                let (sent, read) = tokio::join!(send, from.read_to_end(&mut all));
                sent && read.is_ok() && all == answer
            }
            Ending::Dropped => from.read_exact(&mut vec![0; size / 2]).await.is_ok(),
            Ending::Reset => {
                let (_, read) = tokio::join!(send, from.read_to_end(&mut all));
                read.is_err()
            }
        }
    }

    /// A program with a connection.
    struct Program {
        handle: SocketHandle,
        port: u16,
        size: usize,
        ending: Ending,
        sent: usize,
        got: usize,
        done: bool,
    }

    impl Program {
        /// Send or read a little, as much as `n`.
        fn go_on(&mut self, socket: &mut tcp::Socket<'static>, n: usize) {
            let &mut Program { port, size, .. } = self;
            if self.ending == Ending::Reset && self.got > size / 2 {
                socket.abort();
                self.done = true;
            }
            if self.done || socket.state() == tcp::State::SynSent {
                return;
            }
            if socket.can_recv() {
                let mut data = vec![0; n];
                let read = socket.recv_slice(&mut data).unwrap();
                assert_eq!(data[..read], bytes(port, self.got, self.got + read));
                self.got += read;
            }
            let answered = self.got == size && !socket.may_recv();
            let waits = self.ending == Ending::Server && !answered;
            // One that will reset never gets to say goodbye.
            let all = size - usize::from(self.ending == Ending::Reset);
            if !waits && self.sent < all && socket.can_send() {
                let data = bytes(port, self.sent, all.min(self.sent + n));
                self.sent += socket.send_slice(&data).unwrap();
                if self.sent == size {
                    socket.close();
                }
            }
            let cut = self.ending == Ending::Dropped && !socket.is_open();
            self.done = cut || (self.sent == size && answered);
        }
    }

    /// Many connections at once, with packets, reads, writes, endings and time in
    /// random order, and some packets lost.
    async fn in_random_order(seed: u64) {
        let mut rng = StdRng::seed_from_u64(seed);
        let (mut kernel, tcp) = (Kernel::new(), Tcp::new(1500));
        let mut programs: Vec<Program> = Vec::new();
        let mut servers: HashMap<u16, JoinHandle<bool>> = HashMap::new();
        let mut last = 0;
        let (mut there, mut back) = (VecDeque::new(), VecDeque::new());
        const ENDINGS: [Ending; 5] = [
            Ending::Program,
            Ending::Server,
            Ending::Both,
            Ending::Dropped,
            Ending::Reset,
        ];
        const ALL: u16 = 40;
        for step in 0.. {
            assert!(step < 2_000_000, "seed {seed}: never done");
            match rng.gen_range(0..9) {
                0 if last < ALL => {
                    last += 1;
                    let size = rng.gen_range(1..if last % 7 == 0 { 400_000 } else { 9000 });
                    programs.push(Program {
                        handle: kernel.connect(last),
                        port: last,
                        size,
                        ending: ENDINGS[last as usize % 5],
                        sent: 0,
                        got: 0,
                        done: false,
                    });
                }
                0 | 1 => there.extend(kernel.poll()),
                2 | 3 => back.extend(tcp.poll()),
                4 | 5 => {
                    let forth = rng.gen();
                    let queue = if forth { &mut there } else { &mut back };
                    for _ in 0..rng.gen_range(0..50) {
                        let Some(packet) = queue.pop_front() else {
                            break;
                        };
                        // Only data, and not where goodbyes are said: smoltcp 0.14.0 may
                        // not repeat one when packets are lost around it.
                        let flow = flow(&packet);
                        let port = if forth { flow.src } else { flow.dst }.port();
                        let Program { size, ending, .. } = programs[port as usize - 1];
                        let resets = matches!(ending, Ending::Dropped | Ending::Reset);
                        let goodbye = packet[33] & 0b101 != 0;
                        let data = packet.len() > 20 + usize::from(packet[32] >> 4) * 4;
                        if resets && data && !goodbye && rng.gen_ratio(1, 50) {
                            continue; // lost
                        }
                        if !forth {
                            kernel.wire.incoming.push_back(packet);
                            continue;
                        }
                        let new = !tcp.receive(&flow, &packet);
                        if new && Packet::parse(&packet).unwrap().opens_tcp() {
                            let stream = tcp.accept(flow, packet).unwrap();
                            let server = tokio::spawn(server(stream, port, size, ending));
                            // One that was accepted can't come again.
                            assert!(servers.insert(port, server).is_none());
                        }
                    }
                }
                6 | 7 if !programs.is_empty() => {
                    let program = rng.gen_range(0..programs.len());
                    let n = rng.gen_range(1..20_000);
                    let program = &mut programs[program];
                    program.go_on(kernel.sockets.get_mut(program.handle), n);
                }
                8 => {
                    // A real kernel would keep what a program hasn't read.
                    for program in &mut programs {
                        let socket = kernel.sockets.get_mut::<tcp::Socket>(program.handle);
                        if socket.state() == tcp::State::TimeWait {
                            program.go_on(socket, 1 << 20);
                        }
                    }
                    let ms = if rng.gen_ratio(1, 50) { 2000 } else { 5 };
                    advance(Duration::from_millis(rng.gen_range(0..ms))).await;
                }
                _ => yield_now().await,
            }
            check_turns(&tcp);
            let done = || programs.iter().all(|p| p.done);
            if last == ALL && remembered(&tcp)[0] == 0 && step % 100 == 0 && done() {
                break;
            }
        }
        assert_eq!(remembered(&tcp), [0; 4]);
        assert_eq!(servers.len(), ALL as usize);
        for (port, server) in servers {
            assert!(server.await.unwrap(), "seed {seed}, {port}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_is_left_without_a_turn_whatever_the_order() {
        for seed in 0..SEEDS {
            in_random_order(seed).await;
        }
    }
    const SEEDS: u64 = 10;
}
