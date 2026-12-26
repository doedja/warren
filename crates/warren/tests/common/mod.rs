//! A hub and devices in one process, for the tests of both.
#![allow(dead_code)] // Each test file uses its own part of this.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use warren::egress::Policy;
use warren::hub::{run_with_listeners, HubConfig};
use warren::identity::Identity;
use warren::link::{Link, LinkState};
use warren::node::{Agent, LinkConfig, LinkEvents};
use warren::store::Store;
use warren_proto::Exit;

pub struct Quiet;
impl LinkEvents for Quiet {}

pub struct Hub {
    pub node_addr: SocketAddr,
    pub proxy_addr: SocketAddr,
    pub store: Arc<Store>,
}

/// A hub with one token whose devices may use the network.
pub async fn hub() -> Hub {
    let node = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let store = Arc::new(Store::open(":memory:").unwrap());
    store.add_token("secret", "mine").unwrap();
    store.add_user("u", "p").unwrap();
    let hub = Hub {
        node_addr: node.local_addr().unwrap(),
        proxy_addr: proxy.local_addr().unwrap(),
        store: store.clone(),
    };
    let config = HubConfig {
        store,
        tls: None,
        admin: None,
        public_node_addr: None,
        public_proxy_addr: None,
        public_dashboard_url: Some("https://warren.example.com".into()),
        fingerprint: None,
        udp_relay: None,
        probe_results: None,
        probe: None,
        geo_lookup: None,
        probe_target: warren::hub::ProbeTarget::parse("http://api.ipify.org/").unwrap(),
    };
    tokio::spawn(run_with_listeners(node, proxy, config));
    hub
}

pub struct Device {
    pub link: Link,
    pub pubkey: String,
    pub stop: watch::Sender<bool>,
}

impl Hub {
    pub fn config(&self, name: &str) -> LinkConfig {
        LinkConfig {
            hub: self.node_addr.to_string(),
            token: Some("secret".into()),
            tls: false,
            fingerprint: None,
            insecure: false,
            name: name.into(),
            policy: Policy::default(),
            auto_update: false,
            managed: true,
        }
    }

    pub async fn device(&self, name: &str) -> Device {
        self.device_with(self.config(name)).await
    }

    pub async fn device_with(&self, config: LinkConfig) -> Device {
        let identity = Identity::generate();
        let pubkey = hex::encode(identity.pubkey());
        let link = Link::default();
        let (stop, stopped) = watch::channel(false);
        let agent = Agent::new(identity, link.clone());
        tokio::spawn(async move { agent.connect(&config, &Quiet, stopped).await });
        let mut state = link.watch();
        let settled = state.wait_for(|s| !matches!(s, LinkState::Off | LinkState::Connecting));
        tokio::time::timeout(Duration::from_secs(5), settled)
            .await
            .expect("device never heard from the hub")
            .unwrap();
        Device { link, pubkey, stop }
    }
}

/// Echoes everything, on a loopback port of "every device" in these tests.
pub async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    port
}

pub async fn round_trip<S: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut S) {
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

/// The reason a connection was refused.
pub async fn refused(link: &Link, host: &str, port: u16, exit: Exit) -> String {
    match link.tcp(host, port, exit).await {
        Ok(_) => panic!("{host}:{port} should have been refused"),
        Err(reason) => reason,
    }
}
