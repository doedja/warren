//! Carrying a connection both ways, and noticing when one side gives up.
//!
//! Between two sockets `copy_bidirectional` is enough. A stream on a link can't say
//! as much as a socket: yamux tells of a reset as if it were an ordinary end, and
//! says nothing when a stream is dropped that has finished sending. A download that
//! its program cancelled then stayed open at the exit until the server gave up.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};

use tokio::io::{copy_bidirectional_with_sizes, AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{oneshot, watch};
use tokio::time::{sleep, sleep_until, Duration, Instant, Sleep};

use crate::mux::MuxStream;

/// How much is copied at a time. On Linux as much as yamux puts into one frame: the
/// usual 8 KB make twice as many frames, and each needs memory at both ends of the
/// link, which is slow to get in the programs people download. Elsewhere it gains
/// little, and there a little more would wait in line on slow connections.
const FRAME: usize = if cfg!(target_os = "linux") {
    16 * 1024
} else {
    8 * 1024
};

/// `copy_bidirectional` for what goes over a link.
async fn copy<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_bidirectional_with_sizes(a, b, FRAME, FRAME).await
}

/// The pieces of a running download follow each other more closely than this.
const MOMENT: Duration = Duration::from_millis(100);

/// How long to hold back the goodbye of a program at most, while they do.
const HOLD: Duration = Duration::from_millis(250);

/// Only for answers larger than this. The last piece of a page also comes just
/// before its program closes, and that must not keep its places any longer.
const LARGE: u64 = 64 * 1024;

/// Copy both ways between a program and what it asks for.
///
/// The end of a program looks like it has only finished sending, until something
/// more arrives for it: then its system answers with a reset. A stream to the hub or
/// an exit can only be reset as long as no goodbye was said on it. So in the middle
/// of a download the goodbye waits for the next pieces.
pub async fn ask<P, S>(program: &mut P, target: &mut S) -> io::Result<(u64, u64)>
where
    P: AsyncRead + AsyncWrite + Unpin + ?Sized,
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut target = Target {
        stream: target,
        size: 0,
        last: None,
        until: None,
        timer: None,
    };
    copy(program, &mut target).await
}

struct Target<'a, S: ?Sized> {
    stream: &'a mut S,
    /// How much has come.
    size: u64,
    /// When the last piece came. None before the first and after the end.
    last: Option<Instant>,
    /// The goodbye is said by then, whatever comes.
    until: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for Target<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut *self.stream).poll_read(cx, buf))?;
        let more = buf.filled().len() - before;
        self.size += more as u64;
        self.last = (more > 0).then(Instant::now);
        if more == 0 && self.timer.take().is_some() {
            cx.waker().wake_by_ref(); // Nothing left to wait for.
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for Target<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let until = *self.until.get_or_insert_with(|| Instant::now() + HOLD);
        while let Some(last) = self.last.filter(|_| self.size >= LARGE) {
            let next = until.min(last + MOMENT);
            if next <= Instant::now() {
                break;
            }
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(sleep_until(next)));
            ready!(timer.as_mut().poll(cx));
            self.timer = None;
        }
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

/// How long someone who has finished sending may leave the answer lying before
/// they count as gone. Reading only shows here once half a window has been read, and
/// a window grows with the speed, to 16 MB at 1 Gbit/s, and never shrinks. So this
/// has to be long: whoever was that fast and now reads less than 2.3 KB a second is
/// taken for gone as well.
const GONE_AFTER: Duration = Duration::from_secs(60 * 60);

/// Of more than this many on one link, those that have waited longest go at once.
const MAX_PAUSED: usize = 200;

/// Those on one link who have finished sending and don't read the answer. Each
/// holds a stream at both ends, and nobody can tell whether they are still there.
#[derive(Clone, Default)]
pub struct Paused(Arc<Mutex<Waiting>>);

#[derive(Default)]
struct Waiting {
    next: u64,
    /// Longest first.
    all: BTreeMap<u64, oneshot::Sender<()>>,
}

impl Paused {
    fn wait(&self) -> Pause {
        let (go, told) = oneshot::channel();
        let mut waiting = self.0.lock().unwrap();
        let id = waiting.next;
        waiting.next += 1;
        waiting.all.insert(id, go);
        if waiting.all.len() > MAX_PAUSED {
            waiting.all.pop_first();
        }
        Pause {
            id,
            told,
            time: Box::pin(sleep(GONE_AFTER)),
            paused: self.clone(),
        }
    }
}

/// Ends when it is time to give up.
struct Pause {
    id: u64,
    told: oneshot::Receiver<()>,
    time: Pin<Box<Sleep>>,
    paused: Paused,
}

impl Future for Pause {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Pin::new(&mut self.told).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        self.time.as_mut().poll(cx)
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        self.paused.0.lock().unwrap().all.remove(&self.id);
    }
}

/// Copy both ways between a stream that asks for something and what answers.
///
/// `copy_bidirectional` alone takes giving up for having finished sending, and only
/// passes that on. The one who answers would go on until nothing fits any more, and
/// then wait for ever. This drops both, so that the next one hears of it too.
///
/// One that has finished sending and gives up later says nothing at all. If nothing
/// fits any more, `paused` decides how long that may go on.
pub async fn serve<S>(
    asks: &mut MuxStream,
    answers: &mut S,
    paused: &Paused,
) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    carry(asks, answers, paused, None).await
}

/// The same, but once `stop` is true this also ends when nobody uses it.
pub async fn serve_until<S>(
    asks: &mut MuxStream,
    answers: &mut S,
    paused: &Paused,
    stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let used = Used::default();
    tokio::select! {
        _ = carry(asks, answers, paused, Some(&used)) => {}
        () = used.no_more(stop) => {}
    }
}

async fn carry<S>(
    asks: &mut MuxStream,
    answers: &mut S,
    paused: &Paused,
    used: Option<&Used>,
) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let gone = AtomicBool::new(false);
    let mut asks = Asks {
        stream: asks,
        used,
        gone: &gone,
        listens: true,
        finished: false,
        paused,
        pause: None,
    };
    let mut answers = Answers {
        stream: answers,
        gone: &gone,
    };
    copy(&mut asks, &mut answers).await
}

/// Nobody uses a connection that got its answer and was silent for so long since.
const SILENT: Duration = Duration::from_secs(5);
/// So long if that was too little to be sure that it was the answer: a server also
/// says something of its own when an encrypted connection begins, for example.
const SILENT_IF_UNSURE: Duration = Duration::from_secs(20);
const SURELY_AN_ANSWER: usize = 1024;

/// What tells whether somebody uses a connection.
pub struct Used(Mutex<LastUse>);

struct LastUse {
    /// When the last of an answer had been sent on.
    at: Instant,
    /// How much was answered since something was last asked.
    answered: usize,
    /// Part of it hasn't been sent on yet.
    moving: bool,
}

impl Default for Used {
    fn default() -> Self {
        Used(Mutex::new(LastUse::now()))
    }
}

impl LastUse {
    fn now() -> LastUse {
        LastUse {
            at: Instant::now(),
            answered: SURELY_AN_ANSWER,
            moving: false,
        }
    }
}

impl Used {
    /// Something moved, and that doesn't mean that something else is still to come.
    pub fn now(&self) {
        self.note(|last| *last = LastUse::now());
    }

    fn note(&self, change: impl FnOnce(&mut LastUse)) {
        change(&mut self.0.lock().unwrap());
    }

    /// How long until nobody uses it, if nothing moves. `None` while an answer is
    /// on its way.
    fn left(&self) -> Option<Duration> {
        let last = self.0.lock().unwrap();
        let silent = match last.answered {
            _ if last.moving => return None,
            0 => return None,
            SURELY_AN_ANSWER.. => SILENT,
            _ => SILENT_IF_UNSURE,
        };
        Some(silent.saturating_sub(last.at.elapsed()))
    }

    /// Wait until `stop` is true and nobody uses the connection.
    pub async fn no_more(&self, mut stop: watch::Receiver<bool>) {
        if stop.wait_for(|stop| *stop).await.is_err() {
            // It can't come any more.
            std::future::pending::<()>().await;
        }
        loop {
            match self.left() {
                Some(Duration::ZERO) => return,
                Some(left) => sleep(left).await,
                None => sleep(SILENT).await,
            }
        }
    }
}

struct Asks<'a> {
    stream: &'a mut MuxStream,
    used: Option<&'a Used>,
    gone: &'a AtomicBool,
    /// Its side is still open.
    listens: bool,
    /// Our side isn't any more.
    finished: bool,
    paused: &'a Paused,
    /// While nothing fits and its side is closed.
    pause: Option<Pause>,
}

impl AsyncRead for Asks<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut *self.stream).poll_read(cx, buf))?;
        if buf.filled().len() == before && buf.remaining() > 0 {
            self.listens = false;
            // Only a reset closes both sides while ours is open.
            if !self.finished && self.stream.get_ref().is_closed() {
                self.gone.store(true, Ordering::Relaxed);
            }
        } else if let Some(used) = self.used {
            used.note(|last| last.answered = 0);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Asks<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut *self.stream).poll_write(cx, data);
        if let Some(used) = self.used {
            let size = match written {
                Poll::Ready(Ok(size)) => size,
                _ => 0,
            };
            used.note(|last| {
                last.answered = last.answered.saturating_add(size);
                last.moving = true;
            });
        }
        if let Poll::Ready(done) = written {
            self.pause = None;
            return Poll::Ready(done);
        }
        if self.listens {
            return Poll::Pending;
        }
        let paused = self.paused;
        let pause = self.pause.get_or_insert_with(|| paused.wait());
        ready!(Pin::new(pause).poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut *self.stream).poll_flush(cx))?;
        if let Some(used) = self.used {
            used.note(|last| (last.at, last.moving) = (Instant::now(), false));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut *self.stream).poll_shutdown(cx))?;
        self.finished = true;
        Poll::Ready(Ok(()))
    }
}

struct Answers<'a, S: ?Sized> {
    stream: &'a mut S,
    gone: &'a AtomicBool,
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for Answers<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for Answers<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    /// Comes when all that was sent has been passed on, also what came just before
    /// they gave up.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.gone.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::task::{JoinHandle, JoinSet};
    use tokio::time::timeout;

    use super::*;
    use crate::mux::open;
    use crate::mux::tests::{becomes, link, pair};

    const PATIENCE: Duration = Duration::from_secs(20);

    /// A target that remembers when it was told goodbye.
    struct Told {
        stream: DuplexStream,
        at: Arc<Mutex<Option<Instant>>>,
    }

    impl AsyncRead for Told {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Told {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.at.lock().unwrap().get_or_insert_with(Instant::now);
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    /// A program, the server it talks to, when that was told goodbye, and how it
    /// went.
    struct Asked {
        program: DuplexStream,
        server: DuplexStream,
        told: Arc<Mutex<Option<Instant>>>,
        asking: JoinHandle<io::Result<(u64, u64)>>,
    }

    impl Asked {
        /// The program has got this much of the answer.
        async fn after(size: usize) -> Asked {
            let (mut program, mut near) = duplex(16 * 1024);
            let (stream, mut server) = duplex(16 * 1024);
            let told = Arc::new(Mutex::new(None));
            let mut target = Told {
                stream,
                at: told.clone(),
            };
            let asking = tokio::spawn(async move { ask(&mut near, &mut target).await });
            let (sent, mut got) = (vec![1; size], vec![0; size]);
            let (sending, getting) =
                tokio::join!(server.write_all(&sent), program.read_exact(&mut got));
            sending.unwrap();
            getting.unwrap();
            Asked {
                program,
                server,
                told,
                asking,
            }
        }
    }

    /// The end of a program in the middle of a download. Only what comes next shows
    /// that it's gone, and if a goodbye was said before that, it was in vain.
    #[tokio::test(start_paused = true)]
    async fn a_program_that_is_gone_says_no_goodbye() {
        let mut asked = Asked::after(LARGE as usize).await;
        drop(asked.program);
        sleep(MOMENT / 2).await;
        asked.server.write_all(b"next").await.unwrap();
        assert!(asked.asking.await.unwrap().is_err());
        assert_eq!(*asked.told.lock().unwrap(), None);
    }

    /// When does the server hear that a program has finished sending?
    #[tokio::test(start_paused = true)]
    async fn a_goodbye_waits_only_in_the_middle_of_a_download() {
        let (page, large) = (LARGE as usize - 1, LARGE as usize);
        let (now, short, long) = (Duration::ZERO, MOMENT / 5, MOMENT * 2);
        for (size, quiet_before, pieces_every, hears_after) in [
            // Before anything has come, and after a page: at once.
            (0, now, None, now),
            (0, now, Some(short), now),
            (page, now, None, now),
            // Nothing came lately.
            (large, long, None, now),
            (large, long, Some(short), now),
            // Nothing comes any more, or not for long.
            (large, now, None, MOMENT),
            (large, now, Some(long), MOMENT),
            // More and more comes.
            (large, now, Some(short), HOLD),
        ] {
            let mut asked = Asked::after(size).await;
            sleep(quiet_before).await;
            let start = Instant::now();
            asked.program.write_all(b"bye").await.unwrap();
            asked.program.shutdown().await.unwrap();
            let mut more = 0;
            for _ in 0..50 {
                if pieces_every.is_some() {
                    asked.server.write_all(&[2; 100]).await.unwrap();
                    more += 100;
                }
                sleep(pieces_every.unwrap_or(short)).await;
            }
            let case = format!("{size} bytes, quiet for {quiet_before:?}, then {pieces_every:?}");
            let heard = asked.told.lock().unwrap().expect(&case) - start;
            let off = heard.abs_diff(hears_after);
            assert!(off <= Duration::from_millis(2), "{case}: {heard:?}");
            // The server got it all, and so does the program.
            let mut request = [0; 3];
            asked.server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"bye");
            assert_eq!(asked.server.read(&mut request).await.unwrap(), 0);
            drop(asked.server);
            let mut answer = Vec::new();
            asked.program.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, vec![2; more], "{case}");
            let sizes = asked.asking.await.unwrap().unwrap();
            assert_eq!(sizes, (3, (size + more) as u64), "{case}");
        }
    }

    /// Whoever goes first, nobody waits once the answer has ended.
    #[tokio::test(start_paused = true)]
    async fn after_the_end_of_an_answer_goodbye_is_said_at_once() {
        for program_first in [true, false] {
            let mut asked = Asked::after(LARGE as usize).await;
            let start = Instant::now();
            if program_first {
                asked.program.shutdown().await.unwrap();
                sleep(Duration::from_millis(10)).await;
                asked.server.shutdown().await.unwrap();
            } else {
                asked.server.shutdown().await.unwrap();
                assert_eq!(asked.program.read(&mut [0]).await.unwrap(), 0);
                asked.program.shutdown().await.unwrap();
            }
            asked.asking.await.unwrap().unwrap();
            assert!(start.elapsed() < Duration::from_millis(20));
        }
    }

    /// Says nothing, and notes how much it is told at a time.
    #[derive(Default)]
    struct Notes(Vec<usize>);

    impl AsyncRead for Notes {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Notes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_busy_connection_fills_its_frames() {
        let (mut from, mut one) = duplex(4 * FRAME);
        from.write_all(&[1; 4 * FRAME]).await.unwrap();
        drop(from);
        let mut told = Notes::default();
        let copied = copy(&mut one, &mut told).await.unwrap();
        assert_eq!(copied, (4 * FRAME as u64, 0));
        assert_eq!(told.0, [FRAME; 4]);
    }

    /// Serve the far end of a stream. Returns the other end of what answers, and how
    /// it went.
    fn served(
        mut far: MuxStream,
        paused: &Paused,
    ) -> (DuplexStream, JoinHandle<io::Result<(u64, u64)>>) {
        let (target, mut answers) = duplex(16 * 1024);
        let paused = paused.clone();
        let serving = async move { serve(&mut far, &mut answers, &paused).await };
        (target, tokio::spawn(serving))
    }

    #[tokio::test]
    async fn one_who_finished_sending_gets_the_whole_answer() {
        const SIZE: usize = 1_000_000;
        let (near, far, _link) = pair().await;
        let (mut target, serving) = served(far, &Paused::default());
        let (mut from, mut to) = split(near);
        let asks = async move {
            to.write_all(&[1; SIZE]).await.unwrap();
            to.shutdown().await.unwrap();
        };
        let answers = async move {
            let mut asked = Vec::new();
            target.read_to_end(&mut asked).await.unwrap();
            assert!(asked == [1; SIZE]);
            target.write_all(&[2; SIZE]).await.unwrap();
        };
        let mut answer = Vec::new();
        let all = async { tokio::join!(asks, answers, from.read_to_end(&mut answer)) };
        timeout(PATIENCE, all).await.unwrap().2.unwrap();
        assert!(answer == [2; SIZE]);
        let sizes = (SIZE as u64, SIZE as u64);
        assert_eq!(serving.await.unwrap().unwrap(), sizes);
    }

    #[tokio::test]
    async fn giving_up_is_noticed_after_all_that_was_sent() {
        let (mut near, far, _link) = pair().await;
        let (mut target, serving) = served(far, &Paused::default());
        near.write_all(&[1; 100_000]).await.unwrap();
        near.flush().await.unwrap();
        drop(near);
        let mut asked = Vec::new();
        let read = target.read_to_end(&mut asked);
        timeout(PATIENCE, read).await.unwrap().unwrap();
        assert!(asked == [1; 100_000]);
        let served = timeout(PATIENCE, serving).await.unwrap().unwrap();
        let error = served.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test(start_paused = true)]
    async fn when_told_to_stop_it_ends_as_soon_as_nobody_uses_it() {
        let second = Duration::from_secs(1);
        // What was asked and answered in bytes, how long before the stop, and how
        // long it goes on after it. `None`: until the stop is over.
        for (asked, answered, before, after) in [
            // A browser's connection that isn't used, or was a moment ago.
            (300, 5000, 6, Some(0)),
            (300, 5000, 2, Some(3)),
            // Nobody has asked for anything yet.
            (0, 0, 60, Some(0)),
            // A slow page, or a request that waits for news.
            (300, 0, 0, None),
            (300, 0, 60, None),
            // The server may have said something before the answer, but not for ever.
            (300, 500, 6, Some(14)),
            (300, 500, 60, Some(0)),
        ] {
            let case = (asked, answered, before);
            let (mut near, mut far, _link) = pair().await;
            let (mut target, mut answers) = duplex(16 * 1024);
            let (stop, told) = watch::channel(false);
            let serving = tokio::spawn(async move {
                serve_until(&mut far, &mut answers, &Paused::default(), told).await
            });
            if asked > 0 {
                near.write_all(&vec![1; asked]).await.unwrap();
                target.read_exact(&mut vec![0; asked]).await.unwrap();
            }
            if answered > 0 {
                target.write_all(&vec![2; answered]).await.unwrap();
                near.read_exact(&mut vec![0; answered]).await.unwrap();
            }
            sleep(second * before).await;
            assert!(!serving.is_finished(), "{case:?} ended without a stop");
            let start = Instant::now();
            stop.send_replace(true);
            let ended = timeout(second * 30, serving).await;
            let took = ended.is_ok().then(|| start.elapsed().as_millis() / 1000);
            assert_eq!(took, after, "{case:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_download_goes_on_after_the_stop_however_slowly_it_is_read() {
        let (mut near, mut far, _link) = pair().await;
        let (mut target, mut answers) = duplex(16 * 1024);
        let (_stop, told) = watch::channel(true);
        let serving = tokio::spawn(async move {
            serve_until(&mut far, &mut answers, &Paused::default(), told).await
        });
        const SIZE: usize = 2_000_000;
        tokio::spawn(async move {
            target.write_all(&vec![7; SIZE]).await.unwrap();
            target.shutdown().await.unwrap();
        });
        // More than fits on the way, and nobody reads for longer than the silence.
        for _ in 0..4 {
            sleep(SILENT * 3).await;
            near.read_exact(&mut vec![0; SIZE / 4]).await.unwrap();
        }
        assert_eq!(near.read(&mut [0]).await.unwrap(), 0);
        drop(near);
        timeout(PATIENCE, serving).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_cancelled_download_ends_although_the_server_never_does() {
        let (mut near, far, _link) = pair().await;
        let (mut target, serving) = served(far, &Paused::default());
        let full = Arc::new(AtomicBool::new(false));
        let filled = full.clone();
        tokio::spawn(async move {
            // Until nothing fits any more, and then on.
            let part = [7; 4096];
            let moment = Duration::from_millis(100);
            while let Ok(Ok(())) = timeout(moment, target.write_all(&part)).await {}
            filled.store(true, Ordering::Relaxed);
            while target.write_all(&part).await.is_ok() {}
        });
        near.read_exact(&mut [0; 100_000]).await.unwrap();
        assert!(becomes(|| full.load(Ordering::Relaxed)).await);
        assert!(!serving.is_finished());
        drop(near);
        let served = timeout(PATIENCE, serving).await.unwrap().unwrap();
        assert!(served.is_err());
    }

    /// Hub and exit are two in a row. The second has to hear of it as well.
    #[tokio::test]
    async fn giving_up_is_passed_on() {
        let (near, mut hub, _link) = pair().await;
        let (mut on, exit, _other) = pair().await;
        let (mut target, serving) = served(exit, &Paused::default());
        tokio::spawn(async move { serve(&mut hub, &mut on, &Paused::default()).await });
        tokio::spawn(async move { while target.write_all(&[7; 4096]).await.is_ok() {} });
        drop(near);
        let served = timeout(PATIENCE, serving).await.unwrap().unwrap();
        assert!(served.is_err());
    }

    /// Everything that waits, waits for this much longer.
    async fn later(secs: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(secs)).await;
        tokio::time::resume();
    }

    /// Fast at first, and then 5 MB in 50 minutes, which is less than 2 KB a second.
    #[tokio::test]
    async fn a_slow_reader_gets_everything() {
        const PART: usize = 5_000_000;
        let (mut near, far, _link) = pair().await;
        let paused = Paused::default();
        let (mut target, serving) = served(far, &paused);
        near.shutdown().await.unwrap();
        tokio::spawn(async move { target.write_all(&vec![4; 10 * PART]).await });
        let mut part = vec![0; PART];
        for round in 0..10 {
            let read = near.read_exact(&mut part);
            timeout(PATIENCE, read).await.unwrap().unwrap();
            assert!(part == [4; PART]);
            if (3..9).contains(&round) {
                let waits = || paused.0.lock().unwrap().all.len() == 1;
                assert!(becomes(waits).await);
                later(50 * 60).await;
            }
        }
        assert_eq!(near.read(&mut part).await.unwrap(), 0);
        let sizes = (0, 10 * PART as u64);
        assert_eq!(serving.await.unwrap().unwrap(), sizes);
    }

    /// Someone who goes away after saying goodbye can't be told from one who takes a
    /// break. Only time can, or that there are too many.
    #[tokio::test]
    async fn breaks_are_allowed_but_not_for_ever() {
        let (opener, mut streams, _link) = link().await;
        let paused = Paused::default();
        let mut serving = JoinSet::new();
        // One that has asked and said goodbye, and gets this much.
        let mut ask = async |size: usize| {
            let mut near = open(&opener).await.unwrap();
            near.write_all(b"?").await.unwrap();
            near.shutdown().await.unwrap();
            let far = timeout(PATIENCE, streams.recv()).await;
            let (mut target, serves) = served(far.unwrap().unwrap(), &paused);
            tokio::spawn(async move { target.write_all(&vec![3; size]).await });
            serving.spawn(serves);
            near
        };
        let waits = async |n: usize| becomes(|| paused.0.lock().unwrap().all.len() == n).await;
        const SIZE: usize = 1_000_000;
        let mut near = Vec::new();
        for _ in 0..10 {
            near.push(ask(SIZE).await);
        }
        assert!(waits(10).await);
        later(59 * 60).await;
        // One goes away, the others go on.
        drop(near.pop());
        for stream in &mut near {
            let mut all = Vec::new();
            let read = stream.read_to_end(&mut all);
            timeout(PATIENCE, read).await.unwrap().unwrap();
            assert!(all == [3; SIZE]);
        }
        assert!(waits(1).await);
        later(61).await;
        assert!(waits(0).await);

        // Of many, only the last ones may stay.
        for _ in 0..MAX_PAUSED * 2 {
            drop(ask(SIZE).await);
        }
        assert!(waits(MAX_PAUSED).await);
        let (mut done, mut gone) = (0, 0);
        while done + gone < 10 + MAX_PAUSED {
            let next = timeout(PATIENCE, serving.join_next()).await;
            match next.unwrap().unwrap().unwrap().unwrap() {
                Ok(_) => done += 1,
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    gone += 1;
                }
            }
        }
        assert_eq!((done, gone), (9, 1 + MAX_PAUSED));
    }
}
