//! yamux multiplexing glue for the node<->hub link.
//!
//! One connection (TLS or plain) carries the control channel plus one logical
//! stream per proxied request, replacing the old conn-per-request + warm-pool
//! design. Opening a stream is cheap (no TCP/TLS handshake), so the warm pool
//! is gone.
//!
//! The node opens streams (control stream first, then one per Dial); the hub
//! only accepts them. yamux has no `Control` handle and a `Connection` can
//! only be polled from one place, so each side runs a single driver task that
//! owns the `Connection`: the hub forwards inbound streams over a channel, the
//! node serves outbound-open requests over a channel.

use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures::future::poll_fn;
use futures::AsyncWrite as _;
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

use crate::conn::{Conn, LinkConn};
use crate::outbox::Outbox;

/// A logical stream over the multiplexed connection, exposed with tokio's
/// AsyncRead/AsyncWrite via the compat shim. Used wherever a per-request
/// connection used to be (control stream and each data stream).
pub type MuxStream = Compat<yamux::Stream>;

/// Handle to request new outbound streams from the node-side driver.
pub type Opener = mpsc::Sender<oneshot::Sender<MuxStream>>;

/// Backlog of the channel carrying streams to/from a driver task.
const STREAM_CHANNEL_CAP: usize = 32;

/// Dead-peer read deadline shared by both control loops: no traffic for this
/// long (~3 missed 20s pings) means the peer is gone, tear the link down.
pub const LINK_READ_TIMEOUT: Duration = Duration::from_secs(75);

/// Streams one link may carry at once. yamux closes the whole connection when
/// either side goes over its own limit, so this is more than all that may come
/// together: what the hub asks of a device, what a device asks for itself
/// ([`MAX_CLIENT_STREAMS`]), and what it gave up while the hub is still busy with it.
/// (0.6 and 0.7 allow 2048, and those before yamux's 512.)
const MAX_STREAMS: usize = 4096;

/// Each stream may have 256 KB on the way. Together they may have this much more,
/// for those that are fast.
const ROOM_TO_GROW: usize = 512 << 20;

/// Requests of its own a device keeps open on the link at once.
pub const MAX_CLIENT_STREAMS: usize = 1024;

fn config() -> Config {
    // Otherwise the defaults, sized for proxy splices; per-stream flow control is
    // what keeps one slow target from stalling the others on the connection.
    let mut config = Config::default();
    let window = MAX_STREAMS * yamux::DEFAULT_CREDIT as usize + ROOM_TO_GROW;
    config.set_max_connection_receive_window(Some(window));
    config.set_max_num_streams(MAX_STREAMS);
    config
}

/// RAII guard for an in-flight counter: increments on construction, decrements
/// on drop, so the count stays correct even if the holding task panics. Shared
/// by the hub (per-node dial cap) and the node (drain accounting).
pub struct InFlightGuard(Arc<AtomicU32>);
impl InFlightGuard {
    pub fn new(c: Arc<AtomicU32>) -> Self {
        c.fetch_add(1, Ordering::Relaxed);
        InFlightGuard(c)
    }

    /// Atomically reserve a slot without exceeding `limit` under concurrent dials.
    pub fn try_new(c: Arc<AtomicU32>, limit: u32) -> Option<Self> {
        let mut current = c.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return None;
            }
            match c.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Some(InFlightGuard(c)),
                Err(actual) => current = actual,
            }
        }
    }
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Places for requests. The last [`KEPT_PLACES`] are for ports below 1024, where
/// web pages, mail and names are. Programs that try hundreds of other computers
/// at once, as peer-to-peer ones do, use higher ports and can't take those.
pub struct Places {
    any: Arc<Semaphore>,
    kept: Arc<Semaphore>,
}

const KEPT_PLACES: usize = 64;

impl Places {
    pub fn new(all: usize) -> Self {
        Places {
            any: Arc::new(Semaphore::new(all - KEPT_PLACES)),
            kept: Arc::new(Semaphore::new(KEPT_PLACES)),
        }
    }

    /// A place for a request to `port`, until it is dropped.
    pub fn take(&self, port: u16) -> Option<OwnedSemaphorePermit> {
        let free = |places: &Arc<Semaphore>| places.clone().try_acquire_owned().ok();
        free(&self.any).or_else(|| if port < 1024 { free(&self.kept) } else { None })
    }
}

/// A connection that is to end isn't worth waiting for once nothing has got through
/// for so long.
const STUCK: Duration = Duration::from_secs(3);

/// Owns a driver task and aborts it on drop, so the driver (and the yamux
/// connection it holds) cannot outlive its owner on any return path.
pub struct DriverHandle {
    task: tokio::task::JoinHandle<()>,
    finish: Option<oneshot::Sender<()>>,
}

impl DriverHandle {
    /// End the connection of a [`client`], but first send what its streams have been
    /// given. Whoever has written everything only knows that it waits here, and on a
    /// slow line that can take seconds.
    pub async fn finish(mut self) {
        if let Some(finish) = self.finish.take() {
            let _ = finish.send(());
            let _ = (&mut self.task).await;
        }
    }
}

impl Drop for DriverHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Send what waits in `yconn`, and end it when the other end has all of it.
async fn finish(mut yconn: Connection<Compat<Outbox<LinkConn>>>, mut outbox: Outbox<LinkConn>) {
    let mut sent = outbox.sent();
    while timeout(STUCK, poll_fn(|cx| yconn.poll_close(cx)))
        .await
        .is_err()
    {
        let before = std::mem::replace(&mut sent, outbox.sent());
        if sent == before {
            return;
        }
    }
    // It hangs up once it has read everything. If anything arrived for a connection
    // that is closed here already, the system would drop what it hasn't sent yet.
    let mut rest = vec![0; 16 * 1024];
    let hung_up = async { while let Ok(1..) = outbox.read(&mut rest).await {} };
    let _ = timeout(STUCK, hung_up).await;
}

/// Open a new outbound stream via the node-side driver. Errors if the driver or
/// the underlying connection is gone.
pub async fn open(opener: &Opener) -> Result<MuxStream> {
    let (tx, rx) = oneshot::channel();
    opener
        .send(tx)
        .await
        .map_err(|_| anyhow!("mux driver gone"))?;
    rx.await.map_err(|_| anyhow!("mux stream open failed"))
}

/// Hub side: wrap an accepted node connection as a yamux server and spawn a
/// driver that forwards each inbound stream over the returned channel. The
/// driver MUST keep running for the connection to make progress; the returned
/// [`DriverHandle`] aborts it when dropped.
///
/// Every stream is acknowledged at once. yamux does so only with the first bytes
/// that go back, and stops opening streams while 256 wait for that. A dial that
/// gets no answer, or a client that hasn't spoken yet, can take long, and 256 of
/// those would hold up everything else on the device.
pub fn server(conn: Conn) -> (mpsc::Receiver<MuxStream>, DriverHandle) {
    let outbox = Outbox::new(LinkConn::new(conn));
    let mut yconn = Connection::new(outbox.clone().compat(), config(), Mode::Server);
    let (tx, rx) = mpsc::channel::<MuxStream>(STREAM_CHANNEL_CAP);
    let task = tokio::spawn(async move {
        // Ends on Some(Err)/None (connection closed) or when the receiver drops.
        let mut next =
            async || poll_fn(|cx| outbox.drive(cx, None, |cx| yconn.poll_next_inbound(cx))).await;
        while let Some(Ok(mut s)) = next().await {
            // Writing nothing sends the acknowledgement alone, and a new stream
            // always has room for it. An error is for whoever uses the stream.
            let _ = poll_fn(|cx| Pin::new(&mut s).poll_write(cx, &[])).await;
            if tx.send(s.compat()).await.is_err() {
                break;
            }
        }
    });
    let finish = None;
    (rx, DriverHandle { task, finish })
}

/// Node side: wrap the dialed connection as a yamux client and spawn a driver
/// that serves outbound-open requests. Returns the [`Opener`] plus a
/// [`DriverHandle`] that aborts the driver when dropped.
pub fn client(conn: Conn) -> (Opener, DriverHandle) {
    let outbox = Outbox::new(LinkConn::new(conn));
    let mut yconn = Connection::new(outbox.clone().compat(), config(), Mode::Client);
    let (ask, mut asked) = oneshot::channel();
    let (open_tx, mut open_rx) = mpsc::channel::<oneshot::Sender<MuxStream>>(STREAM_CHANNEL_CAP);
    let task = tokio::spawn(async move {
        // At most one open is in flight at a time; a yamux open is a local frame
        // write (not a round trip), so this is fast and keeps the single
        // &mut Connection borrow simple even under the hub's dial concurrency cap.
        let mut pending: Option<oneshot::Sender<MuxStream>> = None;
        loop {
            enum Ev {
                Opened(yamux::Result<yamux::Stream>),
                OpenReq(oneshot::Sender<MuxStream>),
                Inbound,
                Done,
            }
            let mut work = |cx: &mut Context<'_>| {
                if pending.is_some() {
                    if let Poll::Ready(res) = yconn.poll_new_outbound(cx) {
                        return Poll::Ready(Ev::Opened(res));
                    }
                }
                // Drive the connection. The node never expects inbound streams;
                // if one shows up, drop it (returned as Inbound) and keep going.
                match yconn.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_))) => return Poll::Ready(Ev::Inbound),
                    Poll::Ready(Some(Err(_))) | Poll::Ready(None) => return Poll::Ready(Ev::Done),
                    Poll::Pending => {}
                }
                if pending.is_none() {
                    match open_rx.poll_recv(cx) {
                        Poll::Ready(Some(r)) => return Poll::Ready(Ev::OpenReq(r)),
                        Poll::Ready(None) => return Poll::Ready(Ev::Done),
                        Poll::Pending => {}
                    }
                }
                Poll::Pending
            };
            let ev = tokio::select! {
                biased;
                asked = &mut asked => {
                    // Otherwise the handle is gone, and this task is to end now.
                    if asked.is_ok() {
                        finish(yconn, outbox).await;
                    }
                    return;
                }
                ev = poll_fn(|cx| outbox.drive(cx, Ev::Done, &mut work)) => ev,
            };
            match ev {
                Ev::OpenReq(r) => pending = Some(r),
                Ev::Opened(Ok(s)) => {
                    if let Some(r) = pending.take() {
                        // Receiver may have given up; dropping the stream closes it.
                        let _ = r.send(s.compat());
                    }
                }
                // Open failed: drop the responder so the waiter's open() errors.
                Ev::Opened(Err(_)) => pending = None,
                Ev::Inbound => {}
                Ev::Done => break,
            }
        }
    });
    let finish = Some(ask);
    (open_tx, DriverHandle { task, finish })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};
    use tokio::task::JoinSet;
    use tokio::time::sleep;

    use super::*;

    /// Stands in for a task, and counts how often it was woken.
    #[derive(Default)]
    struct Task(AtomicUsize);

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Task {
        fn new() -> (Arc<Task>, Waker) {
            let task = Arc::new(Task::default());
            (task.clone(), task.into())
        }

        fn woken(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// Where a device opens streams, where the hub gets them, and what keeps the
    /// connection between them going.
    pub(crate) async fn link() -> (Opener, mpsc::Receiver<MuxStream>, impl Sized) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap());
        let (near, far) = tokio::join!(near, listener.accept());
        link_over(near.unwrap(), far.unwrap().0)
    }

    fn link_over(
        near: TcpStream,
        far: TcpStream,
    ) -> (Opener, mpsc::Receiver<MuxStream>, impl Sized) {
        // As on both ends of a real link.
        near.set_nodelay(true).unwrap();
        far.set_nodelay(true).unwrap();
        let (opener, one) = client(Conn::Plain(near));
        let (streams, two) = server(Conn::Plain(far));
        (opener, streams, (one, two))
    }

    /// A line that has room for little at a time.
    async fn small_sockets() -> (TcpStream, TcpStream) {
        let sockets = [TcpSocket::new_v4().unwrap(), TcpSocket::new_v4().unwrap()];
        for socket in &sockets {
            socket.set_send_buffer_size(4096).unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
        }
        let [near, far] = sockets;
        far.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = far.listen(1).unwrap();
        let near = near.connect(listener.local_addr().unwrap());
        let (near, far) = tokio::join!(near, listener.accept());
        (near.unwrap(), far.unwrap().0)
    }

    /// A stream and its other end. Tasks of this test's only thread drive the
    /// connection beneath, so nothing moves until the test waits.
    pub(crate) async fn pair() -> (MuxStream, MuxStream, impl Sized) {
        let (opener, mut streams, link) = link().await;
        let mut near = open(&opener).await.unwrap();
        near.write_all(b"!").await.unwrap();
        let mut far = streams.recv().await.unwrap();
        assert_eq!(far.read_u8().await.unwrap(), b'!');
        (near, far, (opener, streams, link))
    }

    /// Let the connection work until this is so. False if that never happens.
    pub(crate) async fn becomes(mut so: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if so() {
                return true;
            }
            sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Write until there is no more room.
    fn fill(stream: &mut MuxStream, cx: &mut Context<'_>) -> usize {
        let mut written = 0;
        while let Poll::Ready(done) = Pin::new(&mut *stream).poll_write(cx, &[7; 4096]) {
            written += done.unwrap();
            assert!(written < 1 << 20, "it never fills up");
        }
        written
    }

    /// Read all there is.
    fn drain(stream: &mut MuxStream, cx: &mut Context<'_>) -> usize {
        let mut buf = vec![0; 1 << 20];
        let mut buf = ReadBuf::new(&mut buf);
        while Pin::new(&mut *stream).poll_read(cx, &mut buf).is_ready() {}
        buf.filled().len()
    }

    /// The halves of a stream may belong to two tasks: those of both control
    /// streams and of UDP relays do. When one waits for room, the other must not
    /// be woken in its place, or it sleeps for ever.
    #[tokio::test]
    async fn a_reader_does_not_take_the_writers_wakeup() {
        type Wait = fn(&mut MuxStream, &mut Context<'_>) -> bool;
        let waits: [(&str, Wait); 3] = [
            ("write", |s, cx| {
                Pin::new(s).poll_write(cx, b"x").is_pending()
            }),
            ("flush", |s, cx| Pin::new(s).poll_flush(cx).is_pending()),
            ("close", |s, cx| Pin::new(s).poll_shutdown(cx).is_pending()),
        ];
        for (what, waits) in waits {
            let (mut near, _far, _links) = pair().await;
            let ((_, read), (writer, write)) = (Task::new(), Task::new());
            let mut write = Context::from_waker(&write);
            fill(&mut near, &mut write);
            assert!(waits(&mut near, &mut write), "{what} had no reason to wait");
            assert_eq!(drain(&mut near, &mut Context::from_waker(&read)), 0);
            assert_eq!(writer.woken(), 0);
            let woken = becomes(|| writer.woken() > 0).await;
            assert!(woken, "{what} would sleep for ever");
            let done = becomes(|| !waits(&mut near, &mut write)).await;
            assert!(done, "{what} still has to wait");
        }
    }

    #[tokio::test]
    async fn a_writer_does_not_take_the_readers_wakeup() {
        let (mut near, mut far, _links) = pair().await;
        // The other end sends all it may before it hears that some was read.
        const WINDOW: usize = 256 * 1024;
        let nobody = &mut Context::from_waker(Waker::noop());
        let mut sent = 0;
        let all = || {
            sent += fill(&mut far, nobody);
            sent == WINDOW
        };
        assert!(becomes(all).await);
        sleep(Duration::from_millis(500)).await;
        let ((reader, read), (_, write)) = (Task::new(), Task::new());
        let mut read = Context::from_waker(&read);
        let mut write = Context::from_waker(&write);
        // Leave the reader no room to say so, and then ask for more room.
        while fill(&mut near, &mut write) > 0 {}
        assert_eq!(drain(&mut near, &mut read), WINDOW);
        assert_eq!(fill(&mut near, &mut write), 0);
        let more = || {
            if reader.woken() > 0 {
                drain(&mut near, &mut read);
            }
            fill(&mut far, nobody) > 0
        };
        assert!(becomes(more).await, "the other end was never told");
    }

    #[tokio::test]
    async fn everything_arrives_with_a_task_for_each_half() {
        const MESSAGES: u32 = 5000;
        let (near, far, _links) = pair().await;
        let mut tasks = JoinSet::new();
        for stream in [near, far] {
            let (mut read, mut write) = split(stream);
            tasks.spawn(async move {
                for n in 0..MESSAGES {
                    write.write_u32(n).await.unwrap();
                    write.flush().await.unwrap();
                }
                write.shutdown().await.unwrap();
            });
            tasks.spawn(async move {
                for n in 0..MESSAGES {
                    assert_eq!(read.read_u32().await.unwrap(), n);
                }
                assert_eq!(read.read(&mut [0]).await.unwrap(), 0);
            });
        }
        let done = timeout(Duration::from_secs(20), tasks.join_all()).await;
        assert!(done.is_ok(), "it stopped halfway");
    }

    /// Many streams both ways over a line that has room for little at a time, and
    /// readers that take a break now and then.
    #[tokio::test]
    async fn everything_arrives_over_a_line_that_is_often_full() {
        const STREAMS: u8 = 20;
        const BYTES: usize = 300_000;
        let (near, far) = small_sockets().await;
        let (opener, mut streams, _link) = link_over(near, far);

        fn use_it(tasks: &mut JoinSet<()>, stream: MuxStream, says: u8, hears: u8) {
            let (mut read, mut write) = split(stream);
            tasks.spawn(async move {
                write.write_all(&vec![says; BYTES]).await.unwrap();
                write.shutdown().await.unwrap();
            });
            tasks.spawn(async move {
                let (mut heard, mut some) = (0, vec![0; 50_000]);
                loop {
                    let n = read.read(&mut some).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    assert!(some[..n].iter().all(|byte| *byte == hears));
                    heard += n;
                    sleep(Duration::from_millis(u64::from(hears % 3))).await;
                }
                assert_eq!(heard, BYTES);
            });
        }
        let mut tasks = JoinSet::new();
        for n in 0..STREAMS {
            let mut near = open(&opener).await.unwrap();
            near.write_u8(n).await.unwrap();
            let mut far = streams.recv().await.unwrap();
            assert_eq!(far.read_u8().await.unwrap(), n);
            use_it(&mut tasks, near, n, 100 + n);
            use_it(&mut tasks, far, 100 + n, n);
        }
        let done = timeout(Duration::from_secs(60), tasks.join_all()).await;
        assert!(done.is_ok(), "it stopped halfway");
    }

    #[tokio::test]
    async fn what_was_said_arrives_although_the_link_is_dropped() {
        let (mut near, mut far, links) = pair().await;
        near.write_all(&[7; 100_000]).await.unwrap();
        // The driver has its turn, and nothing comes after it.
        sleep(Duration::from_millis(100)).await;
        drop((near, links));
        let mut heard = vec![0; 100_000];
        let all = timeout(Duration::from_secs(5), far.read_exact(&mut heard)).await;
        assert!(all.is_ok_and(|read| read.is_ok()), "the rest is lost");
        assert_eq!(heard, [7; 100_000]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_end_does_not_wait_for_someone_who_never_reads() {
        let (near, far) = small_sockets().await;
        let (opener, driver) = client(Conn::Plain(near));
        let mut stream = open(&opener).await.unwrap();
        // More than the line takes, so it waits here.
        let all = vec![7; 100_000];
        let written = timeout(Duration::from_secs(1), stream.write_all(&all)).await;
        written.expect("the stream has room for it").unwrap();
        let start = tokio::time::Instant::now();
        driver.finish().await;
        assert!(start.elapsed() <= STUCK * 2, "{:?}", start.elapsed());
        drop(far);
    }

    /// A request waits for its answer without holding up the ones after it.
    #[tokio::test]
    async fn streams_that_wait_for_an_answer_do_not_stop_the_next_one() {
        let (opener, mut streams, _link) = link().await;
        let mut waiting = Vec::new();
        while waiting.len() < 1000 {
            let near = timeout(Duration::from_secs(5), open(&opener)).await;
            let Ok(near) = near else {
                panic!("{} streams without an answer, and no more", waiting.len());
            };
            let mut near = near.unwrap();
            near.write_all(b"?").await.unwrap();
            let mut far = streams.recv().await.unwrap();
            assert_eq!(far.read_u8().await.unwrap(), b'?');
            waiting.push((near, far));
        }
        // None of them takes the acknowledgement for data, or for the end.
        for (near, _) in &mut waiting {
            let quiet = poll_fn(|cx| {
                let read = Pin::new(&mut *near).poll_read(cx, &mut ReadBuf::new(&mut [0]));
                Poll::Ready(read.is_pending())
            });
            assert!(quiet.await);
        }
        for (near, far) in &mut waiting {
            far.write_all(b"!").await.unwrap();
            assert_eq!(near.read_u8().await.unwrap(), b'!');
        }
    }

    #[test]
    fn the_last_places_are_for_well_known_ports() {
        let places = Places::new(100);
        let mut taken: Vec<_> = std::iter::from_fn(|| places.take(6881)).collect();
        assert_eq!(taken.len(), 100 - KEPT_PLACES);
        taken.extend(std::iter::from_fn(|| places.take(443)));
        assert_eq!(taken.len(), 100);
        // The first one had a place that is for any port.
        drop(taken.remove(0));
        assert!(places.take(1024).is_some());
        // A well-known port takes one of those while there are any.
        let page = places.take(443).unwrap();
        assert!(places.take(6881).is_none());
        drop(page);
        assert!(places.take(6881).is_some());
    }

    /// The other end may be gone before a stream is acknowledged.
    #[tokio::test]
    async fn streams_given_up_at_once_do_no_harm() {
        let (opener, mut streams, _link) = link().await;
        for n in 0..1000 {
            let mut gone = open(&opener).await.unwrap();
            gone.write_all(b"?").await.unwrap();
            if n % 2 == 0 {
                gone.shutdown().await.unwrap();
            }
            drop(gone);
            let mut other = streams.recv().await.unwrap();
            assert_eq!(other.read_u8().await.unwrap(), b'?');
            assert_eq!(other.read(&mut [0]).await.unwrap(), 0, "its end is seen");
        }
        let mut near = open(&opener).await.unwrap();
        near.write_all(b"!").await.unwrap();
        let mut far = streams.recv().await.unwrap();
        assert_eq!(far.read_u8().await.unwrap(), b'!');
    }
}
