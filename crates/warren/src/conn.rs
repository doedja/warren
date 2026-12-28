use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

/// Set up the TCP connection for a link, at either end.
///
/// Everything a device does shares this one connection, and what waits in the
/// system's buffer goes first. That buffer grows with the speed, so on a slow line
/// everything else would wait behind a second of whatever large transfer is
/// running. So the system takes new data only while less than this is unsent. The
/// rest waits in its own stream, and the streams take turns. What is underway is
/// not limited, so neither is the speed.
pub fn prepare_link(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true); // proxied bytes: no Nagle stalls
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = socket2::SockRef::from(tcp).set_tcp_notsent_lowat(64 * 1024);
}

pub enum Conn {
    Plain(TcpStream),
    ServerTls(ServerTlsStream<TcpStream>),
    ClientTls(ClientTlsStream<TcpStream>),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Conn::ServerTls(s) => Pin::new(s).poll_read(cx, buf),
            Conn::ClientTls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Conn::ServerTls(s) => Pin::new(s).poll_write(cx, buf),
            Conn::ClientTls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_flush(cx),
            Conn::ServerTls(s) => Pin::new(s).poll_flush(cx),
            Conn::ClientTls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Conn::ServerTls(s) => Pin::new(s).poll_shutdown(cx),
            Conn::ClientTls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(target_os = "linux")]
impl Conn {
    fn tcp(&self) -> &TcpStream {
        match self {
            Conn::Plain(s) => s,
            Conn::ServerTls(s) => s.get_ref().0,
            Conn::ClientTls(s) => s.get_ref().0,
        }
    }
}

/// A connection between a device and the hub, which adapts to a line that loses
/// packets, see `congestion.rs`. Only Linux lets a program choose how.
pub struct LinkConn {
    conn: Conn,
    #[cfg(target_os = "linux")]
    control: Option<crate::congestion::Control>,
}

impl LinkConn {
    pub fn new(conn: Conn) -> LinkConn {
        LinkConn {
            #[cfg(target_os = "linux")]
            control: crate::congestion::Control::new(conn.tcp()),
            conn,
        }
    }
}

impl AsyncRead for LinkConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_read(cx, buf)
    }
}

impl AsyncWrite for LinkConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.conn).poll_write(cx, buf);
        #[cfg(target_os = "linux")]
        if result.is_ready() {
            if let Some(control) = &mut this.control {
                if !control.sent(this.conn.tcp()) {
                    this.control = None;
                }
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_shutdown(cx)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn little_waits_unsent_on_a_link() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let tcp = TcpStream::connect(to).await.unwrap();
        prepare_link(&tcp);
        // Nobody reads at the other end, so it stops taking data.
        let _peer = listener.accept().await.unwrap();
        let mut taken = 0;
        while tokio::time::timeout(std::time::Duration::from_millis(200), tcp.writable())
            .await
            .is_ok()
        {
            taken += tcp.try_write(&[0; 16 * 1024]).unwrap_or(0);
        }
        assert!(taken > 0);
        // SAFETY: the socket is open, and the call writes one int.
        let mut unsent: libc::c_int = 0;
        let done = unsafe {
            use std::os::fd::AsRawFd;
            libc::ioctl(tcp.as_raw_fd(), libc::SIOCOUTQNSD, &mut unsent)
        };
        assert_eq!(done, 0);
        // The limit, and the packet that crossed it.
        assert!((1..=128 * 1024).contains(&unsent), "{unsent} bytes unsent");
    }
}
