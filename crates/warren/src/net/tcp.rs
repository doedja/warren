//! TCP connections arriving on the interface, as ordinary async streams.
//!
//! The kernel's TCP is on the other side of the interface, so this end needs one
//! too; smoltcp is it. A connection is not answered until the far end has been
//! reached: `accept` is only called then, and `refuse` otherwise, so programs
//! see "connection refused" where a plain proxy would have accepted and hung up.

use std::collections::{HashMap, VecDeque};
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
    sockets: SocketSet<'static>,
    wire: Wire,
    connections: HashMap<Flow, SocketHandle>,
    /// Connections whose stream is gone but which still have to say goodbye.
    closing: Vec<(Flow, SocketHandle)>,
    epoch: Instant,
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
                sockets: SocketSet::new(Vec::new()),
                wire,
                connections: HashMap::new(),
                closing: Vec::new(),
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
        if !inner.connections.contains_key(flow) {
            return false;
        }
        inner.wire.incoming.push_back(packet.to_vec());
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
        let handle = inner.sockets.add(socket);
        // Fed at once, so the socket listening on this address is this one.
        inner.wire.incoming.push_back(syn);
        inner.poll();
        inner.connections.insert(flow, handle);
        drop(inner);
        self.changed.notify_one();
        Ok(TcpStream {
            tcp: self.clone(),
            flow,
            handle,
        })
    }

    /// Answer `syn` with "connection refused".
    pub fn refuse(&self, syn: Vec<u8>) {
        let mut inner = self.lock();
        // With nothing listening there, that is what the stack says by itself.
        inner.wire.incoming.push_back(syn);
        inner.poll();
        drop(inner);
        self.changed.notify_one();
    }

    /// Process what came in, and collect what has to go out.
    pub fn poll(&self) -> Vec<Vec<u8>> {
        let mut inner = self.lock();
        inner.poll();
        inner.reap();
        inner.wire.outgoing.drain(..).collect()
    }

    /// Wait until [`Tcp::poll`] has something to do besides new packets.
    pub async fn ready(&self) {
        let delay = {
            let mut inner = self.lock();
            let now = inner.now();
            let Inner { iface, sockets, .. } = &mut *inner;
            iface.poll_delay(now, sockets)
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

    fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.wire, &mut self.sockets);
    }

    fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    /// Forget connections that finished closing.
    fn reap(&mut self) {
        let Inner {
            sockets,
            connections,
            closing,
            ..
        } = self;
        closing.retain(|(flow, handle)| {
            let done = matches!(
                sockets.get::<tcp::Socket>(*handle).state(),
                tcp::State::Closed | tcp::State::TimeWait
            );
            if done {
                sockets.remove(*handle);
                // The flow may have been reused by a newer connection.
                if connections.get(flow) == Some(handle) {
                    connections.remove(flow);
                }
            }
            !done
        });
    }
}

/// One connection, from this computer to whatever it wanted to reach.
pub struct TcpStream {
    tcp: Arc<Tcp>,
    flow: Flow,
    handle: SocketHandle,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut inner = self.tcp.lock();
        let socket = inner.socket(self.handle);
        if socket.can_recv() {
            let read = socket
                .recv_slice(buf.initialize_unfilled())
                .map_err(|_| io::ErrorKind::ConnectionReset)?;
            buf.advance(read);
            drop(inner);
            // There is room for more now.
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
        let socket = inner.socket(self.handle);
        if socket.can_send() {
            let sent = socket
                .send_slice(data)
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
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
        self.tcp.lock().socket(self.handle).close();
        self.tcp.changed.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut inner = self.tcp.lock();
        let socket = inner.socket(self.handle);
        // After a goodbye in both directions this lets it finish; otherwise the
        // other side has to learn that data was lost.
        if socket.may_recv() || socket.may_send() {
            socket.abort();
        }
        let closing = (self.flow, self.handle);
        inner.closing.push(closing);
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
