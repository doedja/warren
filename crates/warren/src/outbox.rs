//! What a link has to send leaves in one piece.
//!
//! yamux hands over the header and the body of a frame one after the other, and
//! asks for each frame to be sent before it looks at the next. Every one of those
//! was a TLS record, a system call and a packet of its own, with buffers that the
//! system allocator had to find. [`Outbox`] collects them, and whoever drives the
//! connection sends all of it when yamux has nothing more to say. That is in the
//! same poll, so nothing ever waits for more to come: see [`Outbox::drive`].

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The most that is collected: one TLS record. What is written at once can leave as
/// one packet, and a provider that limits a server's bandwidth may drop it whole.
const ROOM: usize = 16 * 1024;
/// Room for more than this is given back once it hasn't been needed for a while.
const KEEP: usize = 4 * 1024;
const KEEP_FOR: Duration = Duration::from_secs(5);

/// A connection that yamux reads from and writes to, and that its driver sends.
pub struct Outbox<C>(Arc<Mutex<Out<C>>>);

struct Out<C> {
    conn: C,
    waiting: Vec<u8>,
    /// How much of it the connection has taken.
    taken: usize,
    /// How much it has taken ever.
    sent: u64,
    /// The connection had no room for all of it. Until it has, nothing is added:
    /// what waits here would only be late, and each stream should notice.
    full: bool,
    /// When there was last more than [`KEEP`].
    busy: Instant,
}

impl<C> Clone for Outbox<C> {
    fn clone(&self) -> Self {
        Outbox(self.0.clone())
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> Outbox<C> {
    pub fn new(conn: C) -> Self {
        Outbox(Arc::new(Mutex::new(Out {
            conn,
            waiting: Vec::new(),
            taken: 0,
            sent: 0,
            full: false,
            busy: Instant::now(),
        })))
    }

    /// Let the connection work, and send what comes of it. Every poll of the
    /// connection goes through here, so nothing is left behind whichever way it
    /// ends. While there is no room for all of it, the task is woken when there is.
    /// `lost` is the answer if the connection can't send any more.
    pub fn drive<T>(
        &self,
        cx: &mut Context<'_>,
        lost: T,
        connection: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let end = connection(cx);
        let mut out = self.out();
        let was_full = out.full;
        match out.poll_send(cx) {
            Poll::Ready(Err(_)) => return Poll::Ready(lost),
            // yamux may have been turned away a moment ago. Now that there is room,
            // nobody else would tell it.
            Poll::Ready(Ok(())) if was_full => cx.waker().wake_by_ref(),
            _ => {}
        }
        end
    }

    /// Grows as long as something gets through.
    pub fn sent(&self) -> u64 {
        self.out().sent
    }

    /// Only one task ever has it, so this doesn't wait.
    fn out(&self) -> MutexGuard<'_, Out<C>> {
        self.0.lock().unwrap()
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> Out<C> {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.full = true;
        while self.taken < self.waiting.len() {
            let rest = &self.waiting[self.taken..];
            match ready!(Pin::new(&mut self.conn).poll_write(cx, rest))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => (self.taken, self.sent) = (self.taken + n, self.sent + n as u64),
            }
        }
        // TLS may have taken it without passing it all on.
        ready!(Pin::new(&mut self.conn).poll_flush(cx))?;
        self.full = false;
        if self.waiting.len() > KEEP {
            self.busy = Instant::now();
        }
        self.waiting.clear();
        self.taken = 0;
        if self.waiting.capacity() > KEEP && self.busy.elapsed() > KEEP_FOR {
            self.waiting = Vec::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncRead for Outbox<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.out().conn).poll_read(cx, buf)
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Outbox<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut out = self.out();
        if out.full || out.waiting.len() + buf.len() > ROOM {
            ready!(out.poll_send(cx))?;
        }
        let some = &buf[..buf.len().min(ROOM)];
        out.waiting.extend_from_slice(some);
        Poll::Ready(Ok(some.len()))
    }

    /// yamux asks for this after every frame. [`Outbox::drive`] sees to it instead.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut out = self.out();
        ready!(out.poll_send(cx))?;
        Pin::new(&mut out.conn).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    use super::*;

    /// Takes what there is room for, and wakes whoever waits for more.
    #[derive(Default)]
    struct Line {
        room: usize,
        broken: bool,
        closed: bool,
        writes: Vec<Vec<u8>>,
        waits: Option<Waker>,
    }

    #[derive(Clone, Default)]
    struct Far(Arc<Mutex<Line>>);

    impl Far {
        fn with_room(room: usize) -> Far {
            let far = Far::default();
            far.0.lock().unwrap().room = room;
            far
        }

        fn more_room(&self, room: usize) {
            let mut line = self.0.lock().unwrap();
            line.room += room;
            if let Some(waker) = line.waits.take() {
                waker.wake();
            }
        }

        fn writes(&self) -> Vec<usize> {
            self.0.lock().unwrap().writes.iter().map(Vec::len).collect()
        }

        fn all(&self) -> Vec<u8> {
            self.0.lock().unwrap().writes.concat()
        }
    }

    impl AsyncRead for Far {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Far {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut line = self.0.lock().unwrap();
            if line.broken {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if line.room == 0 {
                line.waits = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let some = &buf[..buf.len().min(line.room)];
            line.room -= some.len();
            line.writes.push(some.to_vec());
            Poll::Ready(Ok(some.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0.lock().unwrap().closed = true;
            Poll::Ready(Ok(()))
        }
    }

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
            self.0.swap(0, Ordering::SeqCst)
        }
    }

    /// Write as yamux does: all of it, and then flush. False if it was refused.
    fn say(outbox: &Outbox<Far>, cx: &mut Context<'_>, what: &[u8]) -> bool {
        let mut outbox = outbox.clone();
        let written = Pin::new(&mut outbox).poll_write(cx, what);
        assert!(Pin::new(&mut outbox).poll_flush(cx).is_ready());
        match written {
            Poll::Ready(written) => {
                assert_eq!(written.unwrap(), what.len());
                true
            }
            Poll::Pending => false,
        }
    }

    /// Let it send, with nothing new to say.
    fn rest(outbox: &Outbox<Far>, cx: &mut Context<'_>) {
        assert!(outbox.drive(cx, (), |_| Poll::Pending).is_pending());
    }

    #[test]
    fn what_is_said_in_one_poll_leaves_in_one_piece() {
        let cx = &mut Context::from_waker(Waker::noop());
        // Whichever way the poll ends.
        for end in [Poll::Pending, Poll::Ready("a stream"), Poll::Ready("over")] {
            let far = Far::with_room(1 << 20);
            let outbox = Outbox::new(far.clone());
            let ended = outbox.drive(cx, "lost", |cx| {
                assert!(say(&outbox, cx, &[1; 12]));
                assert!(say(&outbox, cx, &[2; 8192]));
                assert!(say(&outbox, cx, &[3; 12]));
                assert!(far.writes().is_empty());
                end
            });
            assert_eq!(ended, end);
            assert_eq!(far.writes(), [12 + 8192 + 12]);
        }
    }

    #[test]
    fn no_more_than_a_batch_is_collected() {
        let cx = &mut Context::from_waker(Waker::noop());
        let far = Far::with_room(1 << 20);
        let outbox = Outbox::new(far.clone());
        let _ = outbox.drive(cx, (), |cx| {
            for _ in 0..20 {
                assert!(say(&outbox, cx, &[0; 8192]));
            }
            Poll::Pending
        });
        assert_eq!(far.writes(), [ROOM; 10]);
    }

    #[test]
    fn a_full_line_takes_nothing_new_and_wakes_its_task() {
        let (task, waker) = Task::new();
        let cx = &mut Context::from_waker(&waker);
        let far = Far::with_room(100);
        let outbox = Outbox::new(far.clone());
        let _ = outbox.drive(cx, (), |cx| {
            assert!(say(&outbox, cx, &[1; 150]));
            Poll::Pending
        });
        assert_eq!(far.writes(), [100]);
        // The streams are to notice, so it doesn't pile up here.
        let refused = |cx: &mut Context<'_>| {
            assert!(!say(&outbox, cx, &[2; 10]));
            Poll::Pending
        };
        assert!(outbox.drive(cx, (), refused).is_pending());
        assert_eq!(task.woken(), 0);
        far.more_room(1000);
        assert_eq!(task.woken(), 1, "the rest would wait for ever");
        rest(&outbox, cx);
        assert_eq!(far.writes(), [100, 50]);
        assert!(say(&outbox, cx, &[2; 10]));
        rest(&outbox, cx);
        assert_eq!(far.all(), [vec![1; 150], vec![2; 10]].concat());
    }

    /// There may be room again between yamux being refused and the end of the poll.
    #[test]
    fn who_was_refused_is_told_of_room_that_came_meanwhile() {
        let (task, waker) = Task::new();
        let cx = &mut Context::from_waker(&waker);
        let far = Far::with_room(100);
        let outbox = Outbox::new(far.clone());
        assert!(say(&outbox, cx, &[1; 150]));
        rest(&outbox, cx);
        let _ = outbox.drive(cx, (), |cx| {
            assert!(!say(&outbox, cx, &[2; 10]));
            // Without its waker, as if the wakeup had come before.
            far.0.lock().unwrap().waits = None;
            far.more_room(1000);
            Poll::Pending
        });
        assert_eq!(far.writes(), [100, 50]);
        assert_eq!(task.woken(), 1, "nobody tells yamux");
    }

    #[test]
    fn closing_sends_the_rest_first() {
        let (task, waker) = Task::new();
        let cx = &mut Context::from_waker(&waker);
        let far = Far::with_room(100);
        let mut outbox = Outbox::new(far.clone());
        assert!(say(&outbox, cx, &[1; 150]));
        assert!(Pin::new(&mut outbox).poll_shutdown(cx).is_pending());
        assert!(!far.0.lock().unwrap().closed);
        far.more_room(1000);
        assert_eq!(task.woken(), 1);
        assert!(Pin::new(&mut outbox).poll_shutdown(cx).is_ready());
        assert_eq!(far.all(), [1; 150]);
        assert!(far.0.lock().unwrap().closed);
    }

    #[test]
    fn a_broken_line_ends_the_connection() {
        let cx = &mut Context::from_waker(Waker::noop());
        let far = Far::with_room(1000);
        let outbox = Outbox::new(far.clone());
        rest(&outbox, cx);
        far.0.lock().unwrap().broken = true;
        let ended = outbox.drive(cx, "lost", |cx| {
            assert!(say(&outbox, cx, &[1; 150]));
            Poll::Pending
        });
        assert_eq!(ended, Poll::Ready("lost"));
    }

    #[test]
    fn a_quiet_link_gives_its_buffer_back() {
        let cx = &mut Context::from_waker(Waker::noop());
        let outbox = Outbox::new(Far::with_room(1 << 20));
        let speak = |bytes: usize| {
            assert!(say(
                &outbox,
                &mut Context::from_waker(Waker::noop()),
                &vec![0; bytes]
            ));
        };
        speak(ROOM);
        rest(&outbox, cx);
        speak(20);
        rest(&outbox, cx);
        assert!(outbox.out().waiting.capacity() >= ROOM, "it's in use");
        outbox.out().busy -= KEEP_FOR;
        // The next ping, for instance.
        speak(20);
        rest(&outbox, cx);
        assert_eq!(outbox.out().waiting.capacity(), 0);
    }
}
