//! Decides where a connection from this computer goes: to another device, out
//! through one, or straight to the real network. The local proxy, the network
//! interface and `warren nc` all ask here, so they agree.

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::time::{timeout, Duration};
use warren_proto::Exit;

use crate::egress;
use crate::link::Link;
use crate::peers::device_ref;
use crate::settings::Settings;

/// For connections made directly, without the hub's own dial timeout.
const DIRECT_TIMEOUT: Duration = Duration::from_secs(10);

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Stream = Box<dyn Io>;

#[derive(Clone)]
pub struct Router {
    pub link: Link,
    settings: watch::Receiver<Settings>,
}

impl Router {
    pub fn new(link: Link, settings: watch::Receiver<Settings>) -> Self {
        Router { link, settings }
    }

    /// The settings, to follow as they change.
    pub fn settings(&self) -> watch::Receiver<Settings> {
        self.settings.clone()
    }

    /// The exit chosen with `warren use`.
    pub fn exit(&self) -> Option<Exit> {
        self.settings.borrow().exit.clone()
    }

    /// Resolve what someone typed (a device, a country, a group) to an exit.
    pub async fn find_exit(&self, want: &str) -> Result<Exit, String> {
        self.link.recent_peers().await?.find_exit(want)
    }

    /// Connect for a program that asked for the proxy: through the exit it named,
    /// else the one in use, else any device. Without a name, addresses on the
    /// local network are reached directly.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        want: Option<&str>,
    ) -> Result<Stream, String> {
        if device_ref(host).is_some() {
            return self.through(host, port, Exit::Any).await;
        }
        if let Some(want) = want {
            let exit = self.find_exit(want).await?;
            return self.through(host, port, exit).await;
        }
        if on_this_network(host) {
            return self.directly(host, port).await;
        }
        self.through(host, port, self.exit().unwrap_or(Exit::Any))
            .await
    }

    /// Over the network this computer is on, not through the hub.
    pub async fn directly(&self, host: &str, port: u16) -> Result<Stream, String> {
        match timeout(DIRECT_TIMEOUT, egress::connect(host, port)).await {
            Ok(Ok(stream)) => Ok(Box::new(stream)),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("connection timed out".into()),
        }
    }

    pub async fn through(&self, host: &str, port: u16, exit: Exit) -> Result<Stream, String> {
        let tunnel = self.link.tcp(host, port, exit).await?;
        Ok(Box::new(tunnel))
    }
}

/// Is this a name or address that only means something right here?
fn on_this_network(host: &str) -> bool {
    match host.parse() {
        Ok(ip) => egress::is_local(ip),
        Err(_) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_names_and_addresses() {
        for host in [
            "localhost",
            "app.localhost",
            "printer.local",
            "PRINTER.LOCAL.",
            "192.168.1.1",
            "::1",
        ] {
            assert!(on_this_network(host), "{host}");
        }
        for host in ["example.com", "1.1.1.1", "local", "notlocalhost"] {
            assert!(!on_this_network(host), "{host}");
        }
    }
}
