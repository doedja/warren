//! Carrying a connection both ways, and noticing when one side gives up.
//!
//! Between two sockets `copy_bidirectional` is enough. A stream on a link can't say
//! as much as a socket: yamux tells of a reset as if it were an ordinary end. A
//! download that its program cancelled then stayed open at the exit until the
//! server gave up.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{ready, Context, Poll};

use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite, ReadBuf};

use crate::mux::MuxStream;

/// Copy both ways between a stream that asks for something and what answers.
///
/// `copy_bidirectional` alone takes giving up for having finished sending, and only
/// passes that on. The one who answers would go on until nothing fits any more, and
/// then wait for ever. This drops both, so that the next one hears of it too.
pub async fn serve<S>(asks: &mut MuxStream, answers: &mut S) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let gone = AtomicBool::new(false);
    let mut asks = Asks {
        stream: asks,
        gone: &gone,
        finished: false,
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
    /// Our side is closed.
    finished: bool,
}

impl AsyncRead for Asks<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut *self.stream).poll_read(cx, buf))?;
        // The end. Only a reset closes both sides while ours is open.
        if buf.filled().len() == before
            && buf.remaining() > 0
            && !self.finished
            && self.stream.get_ref().is_closed()
        {
            self.gone.store(true, Ordering::Relaxed);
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
        Pin::new(&mut *self.stream).poll_write(cx, data)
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
    use std::sync::Arc;

    use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::task::JoinHandle;
    use tokio::time::{timeout, Duration};

    use super::*;
    use crate::mux::tests::{becomes, pair};

    const PATIENCE: Duration = Duration::from_secs(20);

    /// Serve the far end of a stream. Returns the other end of what answers, and how
    /// it went.
    fn served(mut far: MuxStream) -> (DuplexStream, JoinHandle<io::Result<(u64, u64)>>) {
        let (target, mut answers) = duplex(16 * 1024);
        let serving = tokio::spawn(async move { serve(&mut far, &mut answers).await });
        (target, serving)
    }

    #[tokio::test]
    async fn one_who_finished_sending_gets_the_whole_answer() {
        const SIZE: usize = 1_000_000;
        let (near, far, _link) = pair().await;
        let (mut target, serving) = served(far);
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
        let (mut target, serving) = served(far);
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
        let (mut target, serving) = served(far);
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
        let (mut target, serving) = served(exit);
        tokio::spawn(async move { serve(&mut hub, &mut on).await });
        tokio::spawn(async move { while target.write_all(&[7; 4096]).await.is_ok() {} });
        drop(near);
        let served = timeout(PATIENCE, serving).await.unwrap().unwrap();
        assert!(served.is_err());
    }
}
