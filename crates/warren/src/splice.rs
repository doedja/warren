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

use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{sleep, Duration, Sleep};

use crate::mux::MuxStream;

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
    let gone = AtomicBool::new(false);
    let mut asks = Asks {
        stream: asks,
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
    copy_bidirectional(&mut asks, &mut answers).await
}

struct Asks<'a> {
    stream: &'a mut MuxStream,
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
        if let Poll::Ready(done) = Pin::new(&mut *self.stream).poll_write(cx, data) {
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
        Pin::new(&mut *self.stream).poll_flush(cx)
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
