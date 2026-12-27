//! The device's side of its link to the hub, as the rest of the program sees it:
//! whether it is up, and a way to ask the hub for something over it.
//!
//! `node.rs` keeps the link alive and publishes it here. The local proxy, the
//! network interface and `warren status` all go through [`Link`], so none of
//! them need to know about reconnects.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::time::{timeout, Duration};
use warren_proto::{ClientReply, ClientReq, Exit, Greeting};

use crate::mux::{self, MuxStream, Opener, Places};
use crate::peers::Network;
use crate::wire::{read_msg, write_msg};

/// Longer than the hub's own 30 s dial budget, so its reason arrives first.
const REPLY_TIMEOUT: Duration = Duration::from_secs(35);
/// How long a list of peers stays good enough to route by.
const PEERS_FRESH: Duration = Duration::from_secs(10);
/// How long a request waits for the link to come back before giving up. Covers a
/// reconnect without leaving an app hanging when the hub is really gone.
const LINK_WAIT: Duration = Duration::from_secs(5);

/// Where the link stands.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LinkState {
    /// Told to stay disconnected.
    #[default]
    Off,
    Connecting,
    /// The hub knows this device but nobody has approved it yet.
    Waiting {
        code: String,
        url: Option<String>,
    },
    Online,
    /// The last attempt failed; another is on its way.
    Failed {
        reason: String,
    },
}

/// A raw stream through the hub. Holds one of the link's stream slots.
pub struct Tunnel {
    pub stream: MuxStream,
    _slot: OwnedSemaphorePermit,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub struct Link(Arc<Inner>);

struct Inner {
    state: watch::Sender<LinkState>,
    /// The live connection. `Some(None)` is a hub too old to serve devices.
    opener: watch::Sender<Option<Option<Opener>>>,
    slots: Places,
    peers: Mutex<Option<(Instant, Arc<Network>)>>,
}

impl Default for Link {
    fn default() -> Self {
        Link(Arc::new(Inner {
            state: watch::Sender::new(LinkState::Off),
            opener: watch::Sender::new(None),
            slots: Places::new(mux::MAX_CLIENT_STREAMS),
            peers: Mutex::new(None),
        }))
    }
}

async fn request(
    (opener, slot): (Opener, OwnedSemaphorePermit),
    req: ClientReq,
) -> anyhow::Result<Tunnel> {
    let mut stream = mux::open(&opener).await?;
    write_msg(&mut stream, &Greeting::Client(req)).await?;
    Ok(Tunnel {
        stream,
        _slot: slot,
    })
}

async fn in_time<T>(asked: impl Future<Output = anyhow::Result<T>>) -> Result<T, String> {
    match timeout(REPLY_TIMEOUT, asked).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(_)) => Err("lost the connection to the hub".into()),
        Err(_) => Err("the hub did not answer".into()),
    }
}

fn accepted(reply: ClientReply) -> Result<(), String> {
    match reply {
        ClientReply::Ok => Ok(()),
        ClientReply::Err { reason } => Err(reason),
        ClientReply::Peers { .. } => Err("unexpected answer from the hub".into()),
    }
}

/// Whether the hub does what was asked for.
pub async fn answer(from: &mut (impl AsyncRead + Unpin)) -> Result<(), String> {
    accepted(in_time(async { Ok(read_msg(from).await?) }).await?)
}

/// Withdraws the connection when it ends, however it ends.
pub struct Published(Link);
impl Drop for Published {
    fn drop(&mut self) {
        self.0 .0.opener.send_replace(None);
    }
}

impl Link {
    pub fn state(&self) -> LinkState {
        self.0.state.borrow().clone()
    }

    /// Get told about every change of state.
    pub fn watch(&self) -> watch::Receiver<LinkState> {
        self.0.state.subscribe()
    }

    pub fn set_state(&self, state: LinkState) {
        self.0
            .state
            .send_if_modified(|current| std::mem::replace(current, state.clone()) != state);
    }

    /// Offer a live connection for requests until the guard drops. `None` when
    /// the hub is too old to answer them.
    pub fn publish(&self, opener: Option<Opener>) -> Published {
        self.0.opener.send_replace(Some(opener));
        self.set_state(LinkState::Online);
        Published(self.clone())
    }

    async fn opener(&self) -> Result<Opener, String> {
        let mut rx = self.0.opener.subscribe();
        // Nothing to wait for unless a connection is on its way.
        match self.state() {
            LinkState::Off => return Err("warren is down; run `warren up`".into()),
            LinkState::Waiting { .. } => return Err("this device is waiting for approval".into()),
            _ => {}
        }
        let live = timeout(LINK_WAIT, rx.wait_for(Option::is_some)).await;
        match live {
            Ok(Ok(opener)) => opener.clone().flatten().ok_or_else(|| {
                "the hub is older than 0.6 and can't do this; update it with `warren update` \
                 on the hub"
                    .to_string()
            }),
            _ => Err(match self.state() {
                LinkState::Failed { reason } => format!("not connected to the hub: {reason}"),
                _ => "not connected to the hub".into(),
            }),
        }
    }

    /// The connection, and a place for one more stream on it. `port` is the one it
    /// is about, 0 when it is about the network itself.
    async fn ready(&self, port: u16) -> Result<(Opener, OwnedSemaphorePermit), String> {
        let opener = self.opener().await?;
        let slot = self.0.slots.take(port).ok_or("too many open connections")?;
        Ok((opener, slot))
    }

    /// Ask the hub something and return its answer with the stream it came on.
    async fn ask(&self, req: ClientReq, port: u16) -> Result<(ClientReply, Tunnel), String> {
        let ready = self.ready(port).await?;
        in_time(async {
            let mut tunnel = request(ready, req).await?;
            Ok((read_msg(&mut tunnel).await?, tunnel))
        })
        .await
    }

    async fn open(&self, req: ClientReq, port: u16) -> Result<Tunnel, String> {
        let (reply, tunnel) = self.ask(req, port).await?;
        accepted(reply).map(|()| tunnel)
    }

    /// Connect to `host:port` through `exit`, or to a device by its name or address.
    pub async fn tcp(&self, host: &str, port: u16, exit: Exit) -> Result<Tunnel, String> {
        let host = host.to_string();
        self.open(ClientReq::Tcp { host, port, exit }, port).await
    }

    /// Ask for a UDP relay, a stream of `UdpDatagram` frames both ways, to talk to
    /// `port` in the first place. The hub's [`answer`] comes before the first of
    /// them, but datagrams needn't wait for it: that would cost each conversation a
    /// round trip to the hub.
    pub async fn udp(&self, exit: Exit, port: u16) -> Result<Tunnel, String> {
        let ready = self.ready(port).await?;
        in_time(request(ready, ClientReq::Udp { exit })).await
    }

    /// Ask who is on the network right now.
    pub async fn peers(&self) -> Result<Arc<Network>, String> {
        match self.ask(ClientReq::Peers, 0).await? {
            (ClientReply::Peers { json }, _) => {
                let network: Network =
                    serde_json::from_str(&json).map_err(|e| format!("bad peer list: {e}"))?;
                let network = Arc::new(network);
                *self.0.peers.lock().unwrap() = Some((Instant::now(), network.clone()));
                Ok(network)
            }
            (ClientReply::Err { reason }, _) => Err(reason),
            (ClientReply::Ok, _) => Err("unexpected answer from the hub".into()),
        }
    }

    /// Like [`Link::peers`], but a list a few seconds old will do.
    pub async fn recent_peers(&self) -> Result<Arc<Network>, String> {
        let recent = self
            .0
            .peers
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(at, _)| at.elapsed() < PEERS_FRESH)
            .map(|(_, network)| network.clone());
        match recent {
            Some(network) => Ok(network),
            None => self.peers().await,
        }
    }

    /// The peers for looking up an address, which doesn't change: when the hub
    /// can't be asked, what it said last still holds.
    pub async fn last_peers(&self) -> Option<Arc<Network>> {
        match timeout(Duration::from_secs(2), self.recent_peers()).await {
            Ok(Ok(network)) => Some(network),
            _ => self.0.peers.lock().unwrap().as_ref().map(|p| p.1.clone()),
        }
    }

    /// Ask anew next time: something changed.
    pub fn forget_peers(&self) {
        *self.0.peers.lock().unwrap() = None;
    }

    /// Have the hub forget this device.
    pub async fn leave(&self) -> Result<(), String> {
        self.open(ClientReq::Leave, 0).await.map(drop)
    }
}
