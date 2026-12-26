//! Devices using the network: reach another device by name, go out through one,
//! and be told plainly why something isn't allowed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

use warren::egress::Policy;
use warren::hub::{run_with_listeners, HubConfig};
use warren::identity::Identity;
use warren::link::{Link, LinkState};
use warren::node::{Agent, LinkConfig, LinkEvents};
use warren::store::Store;
use warren::wire::{read_msg, write_msg};
use warren_proto::{Exit, UdpDatagram};

struct Quiet;
impl LinkEvents for Quiet {}

struct Hub {
    node_addr: SocketAddr,
    proxy_addr: SocketAddr,
    store: Arc<Store>,
}

/// A hub with one token whose devices may use the network.
async fn hub() -> Hub {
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
        public_dashboard_url: None,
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

struct Device {
    link: Link,
    pubkey: String,
    stop: watch::Sender<bool>,
}

impl Hub {
    fn config(&self, name: &str) -> LinkConfig {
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

    async fn device(&self, name: &str) -> Device {
        self.device_with(self.config(name)).await
    }

    async fn device_with(&self, config: LinkConfig) -> Device {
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
async fn echo() -> u16 {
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

async fn round_trip<S: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut S) {
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

/// The reason a connection was refused.
async fn refused(link: &Link, host: &str, port: u16, exit: Exit) -> String {
    match link.tcp(host, port, exit).await {
        Ok(_) => panic!("{host}:{port} should have been refused"),
        Err(reason) => reason,
    }
}

#[tokio::test]
async fn devices_reach_each_other_by_name_and_address() {
    let (hub, port) = (hub().await, echo().await);
    let laptop = hub.device("laptop").await;
    let _home = hub.device("Home PC").await;

    let network = laptop.link.peers().await.unwrap();
    assert!(network.me.access);
    assert_eq!(network.me.name, "laptop");
    assert_eq!(network.peers.len(), 1);
    let home = &network.peers[0];
    assert_eq!(home.name, "Home PC");
    assert!(home.online && home.exit && home.device);
    let ip = home.ip.unwrap().to_string();

    for host in ["home-pc.warren", "HOME-PC.warren.", &ip] {
        let mut tunnel = laptop.link.tcp(host, port, Exit::Any).await.unwrap();
        round_trip(&mut tunnel.stream).await;
    }
    let by_exit = Exit::Device("home-pc".into());
    let mut tunnel = laptop.link.tcp("ignored", port, by_exit).await.unwrap();
    round_trip(&mut tunnel.stream).await;

    let reason = refused(&laptop.link, "nas.warren", port, Exit::Any).await;
    assert_eq!(reason, "no device called 'nas'");
}

#[tokio::test]
async fn devices_go_out_through_each_other_but_never_themselves() {
    let (hub, port) = (hub().await, echo().await);
    let laptop = hub.device("laptop").await;
    let reason = refused(&laptop.link, "127.0.0.1", port, Exit::Any).await;
    assert_eq!(reason, "no other device is online");

    let home = hub.device("home").await;
    for exit in [
        Exit::Any,
        Exit::Name("home".into()),
        Exit::Group("mine".into()),
    ] {
        let mut tunnel = laptop.link.tcp("127.0.0.1", port, exit).await.unwrap();
        round_trip(&mut tunnel.stream).await;
    }
    let gone = Exit::Region("Atlantis".into());
    let reason = refused(&laptop.link, "127.0.0.1", port, gone).await;
    assert_eq!(reason, "no device in Atlantis is online");

    home.stop.send(true).unwrap();
    let offline = async {
        loop {
            let reason = refused(&laptop.link, "home.warren", port, Exit::Any).await;
            if reason == "home is offline" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), offline)
        .await
        .expect("a stopped device should read as offline");
}

#[tokio::test]
async fn udp_goes_through_a_device() {
    let hub = hub().await;
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0; 64];
        while let Ok((len, from)) = server.recv_from(&mut buf).await {
            let _ = server.send_to(&buf[..len], from).await;
        }
    });
    let laptop = hub.device("laptop").await;
    let _home = hub.device("home").await;
    let mut relay = laptop.link.udp(Exit::Device("home".into())).await.unwrap();
    let sent = UdpDatagram {
        host: "127.0.0.1".into(),
        port,
        data: b"hello".to_vec(),
    };
    write_msg(&mut relay.stream, &sent).await.unwrap();
    let back: UdpDatagram =
        tokio::time::timeout(Duration::from_secs(5), read_msg(&mut relay.stream))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(back.data, b"hello");
}

#[tokio::test]
async fn a_device_without_access_can_only_share() {
    let (hub, port) = (hub().await, echo().await);
    hub.store.set_token_access("secret", false).unwrap();
    let guest = hub.device("guest").await;
    hub.store.set_token_access("secret", true).unwrap();
    let laptop = hub.device("laptop").await;

    let reason = refused(&guest.link, "laptop.warren", port, Exit::Any).await;
    assert!(reason.contains("may only share"), "{reason}");
    let network = guest.link.peers().await.unwrap();
    assert!(!network.me.access);
    assert!(network.peers.is_empty(), "it learned about other devices");
    // Others can still go through it.
    let via = Exit::Name("guest".into());
    let mut tunnel = laptop.link.tcp("127.0.0.1", port, via).await.unwrap();
    round_trip(&mut tunnel.stream).await;

    // Allowed later, without reconnecting; and taken away again.
    assert!(hub.store.set_node_access(&guest.pubkey, true).unwrap());
    let mut tunnel = guest
        .link
        .tcp("laptop.warren", port, Exit::Any)
        .await
        .unwrap();
    round_trip(&mut tunnel.stream).await;
    assert!(hub.store.set_node_access(&guest.pubkey, false).unwrap());
    refused(&guest.link, "laptop.warren", port, Exit::Any).await;
}

#[tokio::test]
async fn a_device_that_does_not_share_is_reachable_but_no_exit() {
    let (hub, port) = (hub().await, echo().await);
    let mut config = hub.config("private");
    config.policy.share = false;
    let _private = hub.device_with(config).await;
    let mut config = hub.config("shielded");
    config.policy.shields_up = true;
    let _shielded = hub.device_with(config).await;
    let laptop = hub.device("laptop").await;

    let mut tunnel = laptop
        .link
        .tcp("private.warren", port, Exit::Any)
        .await
        .unwrap();
    round_trip(&mut tunnel.stream).await;
    let shares = |network: &warren::peers::Network, name: &str| {
        network.peers.iter().any(|p| p.name == name && p.exit)
    };
    // Its preference follows the welcome by a message, so allow it a moment.
    let settled = async {
        while shares(&laptop.link.peers().await.unwrap(), "private") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), settled)
        .await
        .expect("the hub never learned that it doesn't share");
    let through = Exit::Name("private".into());
    refused(&laptop.link, "127.0.0.1", port, through).await;

    // Shields up refuses the device itself, by its own decision.
    let reason = refused(&laptop.link, "shielded.warren", port, Exit::Any).await;
    assert!(reason.contains("shields up"), "{reason}");
}

#[tokio::test]
async fn an_unknown_device_waits_for_approval_and_then_joins() {
    let hub = hub().await;
    let mut config = hub.config("phone");
    config.token = None;
    let identity = Identity::generate();
    let pubkey = hex::encode(identity.pubkey());
    let link = Link::default();
    let agent = Agent::new(identity, link.clone());
    let (_stop, stopped) = watch::channel(false);
    let end = agent.connect(&config, &Quiet, stopped.clone()).await;
    let LinkState::Waiting { code, .. } = link.state() else {
        panic!("expected to be waiting, got {end:?}");
    };
    // The hub works out the same code from the key it saw.
    let ours = warren::identity::approve_code(&hex::decode(&pubkey).unwrap(), None);
    assert_eq!(code, ours);
    let reason = link.peers().await.unwrap_err();
    assert_eq!(reason, "this device is waiting for approval");

    hub.store.approve_node(&pubkey, "phone", true).unwrap();
    // The hub refuses a replayed handshake, which one from the same second is.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    tokio::spawn(async move { agent.connect(&config, &Quiet, stopped).await });
    assert!(link.peers().await.unwrap().me.access);

    link.leave().await.unwrap();
    assert!(hub.store.list_nodes().unwrap().is_empty());
}

#[tokio::test]
async fn the_shared_proxy_reaches_devices_by_name() {
    let (hub, port) = (hub().await, echo().await);
    let _home = hub.device("home").await;
    let connect = |host: &'static str| async move {
        let mut stream = TcpStream::connect(hub.proxy_addr).await.unwrap();
        // u:p
        let head = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        (stream, String::from_utf8(head).unwrap())
    };
    let (mut stream, head) = connect("home.warren").await;
    assert!(head.contains(" 200 "), "{head}");
    round_trip(&mut stream).await;
    let (_, head) = connect("nas.warren").await;
    assert!(head.contains(" 502 "), "{head}");
}
