//! End-to-end tests for routing through local external-proxy fixtures.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use base64::Engine;
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
};
use warren::{
    hub::{run_with_listeners, HubConfig, ProbeOk},
    node::{run_agent, RunArgs},
    store::{AddUpstream, Store, UpstreamUpdate},
    upstream::{parse_line, Scheme},
};

async fn http_target() -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let authorization_stripped = Arc::new(AtomicBool::new(false));
    let observed = authorization_stripped.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let observed = observed.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0];
                while head.len() < 8192 {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                observed.store(
                    !String::from_utf8_lossy(&head)
                        .to_ascii_lowercase()
                        .contains("proxy-authorization:"),
                    Ordering::Relaxed,
                );
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (address, authorization_stripped)
}

async fn echo_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut data = [0u8; 4];
                if stream.read_exact(&mut data).await.is_ok() {
                    let _ = stream.write_all(&data).await;
                }
            });
        }
    });
    address
}

async fn http_proxy(expected_auth: Option<String>) -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let observed_auth = Arc::new(AtomicBool::new(false));
    let observed = observed_auth.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let observed = observed.clone();
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0];
                while head.len() < 16 * 1024 {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&head);
                let auth = request
                    .lines()
                    .find_map(|line| line.strip_prefix("Proxy-Authorization: "));
                observed.store(auth == expected_auth.as_deref(), Ordering::Relaxed);
                if expected_auth.is_some() && auth != expected_auth.as_deref() {
                    let _ = stream
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }
                let Some(target) = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                else {
                    return;
                };
                let Ok(mut destination) = TcpStream::connect(target).await else {
                    return;
                };
                if stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_ok()
                {
                    let _ = copy_bidirectional(&mut stream, &mut destination).await;
                }
            });
        }
    });
    (address, observed_auth)
}

async fn tagged_http_proxy(tag: [u8; 4]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tag = tag;
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0];
                while head.len() < 16 * 1024 {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut request = [0; 4];
                if stream.read_exact(&mut request).await.is_ok() {
                    let _ = stream.write_all(&tag).await;
                }
            });
        }
    });
    address
}

async fn sticky_trip(proxy: SocketAddr, username: &str) -> Option<[u8; 4]> {
    let mut client = TcpStream::connect(proxy).await.ok()?;
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{username}:p"));
    let request = format!("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {token}\r\n\r\n");
    client.write_all(request.as_bytes()).await.ok()?;
    let mut response = Vec::new();
    let mut byte = [0];
    while response.len() < 1024 {
        client.read_exact(&mut byte).await.ok()?;
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !String::from_utf8_lossy(&response).contains(" 200 ") {
        return None;
    }
    client.write_all(b"PING").await.ok()?;
    let mut tag = [0; 4];
    client.read_exact(&mut tag).await.ok()?;
    Some(tag)
}

async fn socks5_proxy() -> SocketAddr {
    socks5_proxy_with_auth(None).await
}

async fn socks5_proxy_with_auth(credentials: Option<(&'static str, &'static str)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if stream.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                let mut methods = vec![0; greeting[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if let Some((username, password)) = credentials {
                    if stream.write_all(&[5, 2]).await.is_err() {
                        return;
                    }
                    let mut auth_head = [0; 2];
                    if stream.read_exact(&mut auth_head).await.is_err()
                        || auth_head != [1, username.len() as u8]
                    {
                        return;
                    }
                    let mut got_username = vec![0; auth_head[1] as usize];
                    if stream.read_exact(&mut got_username).await.is_err() {
                        return;
                    }
                    let mut pass_len = [0];
                    if stream.read_exact(&mut pass_len).await.is_err()
                        || pass_len[0] as usize != password.len()
                    {
                        return;
                    }
                    let mut got_password = vec![0; pass_len[0] as usize];
                    if stream.read_exact(&mut got_password).await.is_err() {
                        return;
                    }
                    let ok =
                        got_username == username.as_bytes() && got_password == password.as_bytes();
                    if stream
                        .write_all(&[1, if ok { 0 } else { 1 }])
                        .await
                        .is_err()
                        || !ok
                    {
                        return;
                    }
                } else if stream.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut request = [0u8; 4];
                if stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                let host = match request[3] {
                    1 => {
                        let mut ip = [0; 4];
                        if stream.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut len = [0];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut name = vec![0; len[0] as usize];
                        if stream.read_exact(&mut name).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&name).to_string()
                    }
                    4 => {
                        let mut ip = [0; 16];
                        if stream.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(ip).to_string()
                    }
                    _ => return,
                };
                let mut port_bytes = [0; 2];
                if stream.read_exact(&mut port_bytes).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_bytes);
                let Ok(mut destination) = TcpStream::connect((host.as_str(), port)).await else {
                    return;
                };
                if stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_ok()
                {
                    let _ = copy_bidirectional(&mut stream, &mut destination).await;
                }
            });
        }
    });
    address
}

async fn start_hub(
    rows: Vec<(&str, &str, Option<&str>)>,
) -> (
    SocketAddr,
    mpsc::UnboundedSender<(i64, Result<ProbeOk, String>)>,
) {
    let (proxy, _, probes, _) = start_hub_configured(rows, &[], false).await;
    (proxy, probes)
}

async fn start_hub_configured(
    rows: Vec<(&str, &str, Option<&str>)>,
    disabled: &[&str],
    udp: bool,
) -> (
    SocketAddr,
    Arc<Store>,
    mpsc::UnboundedSender<(i64, Result<ProbeOk, String>)>,
    SocketAddr,
) {
    start_hub_with_auth(rows, disabled, udp, true).await
}

async fn start_hub_with_auth(
    rows: Vec<(&str, &str, Option<&str>)>,
    disabled: &[&str],
    udp: bool,
    auth_required: bool,
) -> (
    SocketAddr,
    Arc<Store>,
    mpsc::UnboundedSender<(i64, Result<ProbeOk, String>)>,
    SocketAddr,
) {
    let temp_db = if auth_required {
        None
    } else {
        Some(std::env::temp_dir().join(format!("warren-e2e-open-{}.db", rand::random::<u64>())))
    };
    let store = Arc::new(
        Store::open(
            temp_db
                .as_deref()
                .and_then(|p| p.to_str())
                .unwrap_or(":memory:"),
        )
        .unwrap(),
    );
    // Seed a temporary user when populating upstreams so the store guard accepts
    // them; if the test specifically requests an open (auth-off) hub, drop all
    // users via SQL afterward to simulate a pre-existing DB with no proxy users.
    store.add_user("u", "p").unwrap();
    store.add_token("device-token", "devices").unwrap();
    let mut ids = Vec::new();
    for (name, url, group) in rows {
        let spec = parse_line(url, Scheme::Http).unwrap();
        let AddUpstream::Inserted(id) = store.add_upstream(name, &spec, group).unwrap() else {
            panic!("expected new upstream");
        };
        let enabled = !disabled.contains(&name);
        if !enabled {
            store
                .update_upstream(
                    id,
                    UpstreamUpdate {
                        enabled: Some(false),
                        ..UpstreamUpdate::default()
                    },
                )
                .unwrap();
        }
        ids.push((id, enabled));
    }
    if let Some(ref db_path) = temp_db {
        rusqlite::Connection::open(db_path)
            .unwrap()
            .execute("DELETE FROM proxy_users", [])
            .unwrap();
    }
    let node_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_addr = node_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let relay = if udp {
        Some(UdpSocket::bind("127.0.0.1:0").await.unwrap())
    } else {
        None
    };
    let (probe_tx, probe_rx) = mpsc::unbounded_channel();
    let hub_store = store.clone();
    tokio::spawn(async move {
        let _ = run_with_listeners(
            node_listener,
            proxy_listener,
            HubConfig {
                store: hub_store,
                tls: None,
                admin: None,
                public_node_addr: None,
                public_proxy_addr: None,
                public_dashboard_url: None,
                fingerprint: None,
                udp_relay: relay,
                probe_results: Some(probe_rx),
                probe: None,
                geo_lookup: Some(Arc::new(|_| Box::pin(async { None }))),
                probe_target: warren::hub::ProbeTarget::parse("http://api.ipify.org/").unwrap(),
            },
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    for (id, enabled) in ids {
        if enabled {
            probe_tx
                .send((
                    id,
                    Ok(ProbeOk {
                        country: Some("United States".into()),
                        ..ProbeOk::default()
                    }),
                ))
                .unwrap();
        }
    }
    (proxy_addr, store, probe_tx, node_addr)
}

async fn round_trip(proxy: SocketAddr, target: SocketAddr, user: &str) -> bool {
    let mut client = match TcpStream::connect(proxy).await {
        Ok(c) => c,
        Err(_) => return false,
    };
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:p"));
    let request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {token}\r\n\r\n"
    );
    if client.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut response = Vec::new();
    let mut byte = [0];
    while response.len() < 1024 {
        if client.read_exact(&mut byte).await.is_err() {
            return false;
        }
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !String::from_utf8_lossy(&response).contains(" 200 ") {
        return false;
    }
    if client.write_all(b"PING").await.is_err() {
        return false;
    }
    let mut reply = [0; 4];
    client.read_exact(&mut reply).await.is_ok() && &reply == b"PING"
}

async fn socks_client_trip(proxy: SocketAddr, target: SocketAddr, username: Option<&str>) -> bool {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let greeting: &[u8] = if username.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    client.write_all(greeting).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    if let Some(username) = username {
        assert_eq!(method, [5, 2], "optional auth must preserve the selector");
        client.write_all(&[1, username.len() as u8]).await.unwrap();
        client.write_all(username.as_bytes()).await.unwrap();
        client.write_all(&[1, b'p']).await.unwrap();
        let mut auth = [0; 2];
        client.read_exact(&mut auth).await.unwrap();
        if auth != [1, 0] {
            return false;
        }
    } else if method != [5, 0] {
        return false;
    }
    let SocketAddr::V4(target) = target else {
        unreachable!()
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    if reply[1] != 0 {
        return false;
    }
    client.write_all(b"PING").await.unwrap();
    let mut echo = [0; 4];
    client.read_exact(&mut echo).await.is_ok() && &echo == b"PING"
}

#[tokio::test]
async fn no_user_hub_never_routes_external_proxies_while_devices_keep_optional_selectors() {
    let target = echo_target().await;
    let (upstream, _) = http_proxy(None).await;
    let url = format!("http://{upstream}");
    let (proxy, _, _, node_addr) =
        start_hub_with_auth(vec![("external", &url, Some("vendor"))], &[], false, false).await;

    // Even when an upstream exists in SQLite with 0 proxy users, it must NEVER
    // be reachable without authentication via HTTP CONNECT or SOCKS5.
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    assert!(
        String::from_utf8_lossy(&head).contains(" 502 "),
        "open hub must not route to external upstream: {}",
        String::from_utf8_lossy(&head)
    );
    for username in [
        "+external",
        "-group-vendor",
        "-type-external",
        "-region-United States",
        "-region-US",
    ] {
        assert!(
            !round_trip(proxy, target, username).await,
            "open hub must reject HTTP {username}"
        );
        assert!(
            !socks_client_trip(proxy, target, Some(username)).await,
            "open hub must reject SOCKS5 {username}"
        );
    }
    assert!(!socks_client_trip(proxy, target, None).await);

    // Devices still work on an open hub, including optional route selectors.
    let key_file =
        std::env::temp_dir().join(format!("warren-open-device-{}.key", rand::random::<u64>()));
    tokio::spawn(async move {
        let _ = run_agent(RunArgs {
            join: None,
            hub: Some(node_addr.to_string()),
            token: Some("device-token".into()),
            key_file: Some(key_file.to_string_lossy().into_owned()),
            name: "open-device".into(),
            tls: false,
            hub_fingerprint: None,
            insecure: false,
            auto_update: false,
        })
        .await;
    });
    let mut device_online = false;
    for _ in 0..30 {
        if round_trip(proxy, target, "+open-device").await {
            device_online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(device_online, "device should be routable on open hub");
    assert!(socks_client_trip(proxy, target, None).await);
    assert!(socks_client_trip(proxy, target, Some("+open-device")).await);
    assert!(
        !round_trip(proxy, target, "+external").await,
        "upstream pin must stay rejected even with a device online"
    );
    assert!(!socks_client_trip(proxy, target, Some("+external")).await);

    // With a configured proxy user, authentication is required and upstreams work.
    let (protected, _) = start_hub(vec![("external", &url, None)]).await;
    assert!(
        !socks_client_trip(protected, target, None).await,
        "a configured user requires authentication"
    );
    assert!(!socks_client_trip(protected, target, Some("unknown+external")).await);
    assert!(socks_client_trip(protected, target, Some("u+external")).await);
}

#[tokio::test]
async fn pool_pin_group_failover_and_proxy_auth_stripping() {
    let target = echo_target().await;
    let expected_proxy_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:secret")
    );
    let (live, auth_seen) = http_proxy(Some(expected_proxy_auth)).await;
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let url_live = format!("http://alice:secret@127.0.0.1:{}", live.port());
    let url_dead = format!("http://127.0.0.1:{}", dead.port());
    let (proxy, _) = start_hub(vec![
        ("dead", &url_dead, Some("blue")),
        ("working", &url_live, Some("blue")),
    ])
    .await;
    assert!(
        round_trip(proxy, target, "u").await,
        "pool should fail over from dead to live"
    );
    assert!(
        round_trip(proxy, target, "u+working").await,
        "explicit upstream pin should work"
    );
    assert!(
        round_trip(proxy, target, "u-group-blue").await,
        "group route should include upstream group"
    );
    assert!(
        round_trip(proxy, target, "u-region-United States").await,
        "region route should use the probed country"
    );
    assert!(
        round_trip(proxy, target, "u-region-US").await,
        "a country's code should do as well"
    );
    assert!(
        !round_trip(proxy, target, "u-region-CA").await,
        "another country's shouldn't"
    );
    assert!(
        auth_seen.load(Ordering::Relaxed),
        "client proxy authorization must not be forwarded upstream"
    );
}

#[tokio::test]
async fn session_selector_stays_on_its_chosen_upstream() {
    let first = tagged_http_proxy(*b"ONE1").await;
    let second = tagged_http_proxy(*b"TWO2").await;
    let first_url = format!("http://127.0.0.1:{}", first.port());
    let second_url = format!("http://127.0.0.1:{}", second.port());
    let (proxy, _, _, _) = start_hub_configured(
        vec![("first", &first_url, None), ("second", &second_url, None)],
        &[],
        true,
    )
    .await;
    let initial = sticky_trip(proxy, "u-session-sticky").await.unwrap();
    assert!(initial == *b"ONE1" || initial == *b"TWO2");
    let repeated = sticky_trip(proxy, "u-session-sticky").await.unwrap();
    assert_eq!(
        repeated, initial,
        "sticky session should retain the first upstream"
    );
    assert_eq!(
        udp_associate_reply(proxy, "u-session-sticky").await,
        0x07,
        "UDP cannot use a session already pinned to an upstream"
    );
}

#[tokio::test]
async fn external_kind_selector_works_with_a_device_online() {
    let target = echo_target().await;
    let proxy_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:secret")
    );
    let (upstream, used) = http_proxy(Some(proxy_auth)).await;
    let url = format!("http://alice:secret@127.0.0.1:{}", upstream.port());
    let (proxy, _, _, node_addr) =
        start_hub_configured(vec![("external", &url, None)], &[], false).await;
    let key_file =
        std::env::temp_dir().join(format!("warren-upstream-device-{}.key", std::process::id()));
    tokio::spawn(async move {
        let _ = run_agent(RunArgs {
            join: None,
            hub: Some(node_addr.to_string()),
            token: Some("device-token".into()),
            key_file: Some(key_file.to_string_lossy().into_owned()),
            name: "online-device".into(),
            tls: false,
            hub_fingerprint: None,
            insecure: false,
            auto_update: false,
        })
        .await;
    });
    let mut device_online = false;
    for _ in 0..30 {
        if round_trip(proxy, target, "u-type-device").await {
            device_online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(device_online, "test device never became routable");
    assert!(round_trip(proxy, target, "u-type-external").await);
    assert!(
        used.load(Ordering::Relaxed),
        "type-external must choose the upstream despite an online device"
    );
}

#[tokio::test]
async fn socks_upstream_and_external_kind_route() {
    let target = echo_target().await;
    let socks = socks5_proxy().await;
    let url = format!("socks5://127.0.0.1:{}", socks.port());
    let (proxy, _) = start_hub(vec![("socks", &url, None)]).await;
    assert!(round_trip(proxy, target, "u-type-external").await);
    assert!(round_trip(proxy, target, "u+socks").await);

    let auth_socks = socks5_proxy_with_auth(Some(("user", "secret"))).await;
    let auth_url = format!("socks5://user:secret@127.0.0.1:{}", auth_socks.port());
    let (auth_proxy, _) = start_hub(vec![("socks-auth", &auth_url, None)]).await;
    assert!(round_trip(auth_proxy, target, "u+socks-auth").await);
}

#[tokio::test]
async fn plain_http_strips_client_proxy_credentials() {
    let (target, auth_stripped) = http_target().await;
    let (upstream, _) = http_proxy(None).await;
    let url = format!("http://127.0.0.1:{}", upstream.port());
    let (proxy, _) = start_hub(vec![("http", &url, None)]).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let token = base64::engine::general_purpose::STANDARD.encode("u:p");
    let request = format!("GET http://{target}/resource HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {token}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"));
    assert!(
        auth_stripped.load(Ordering::Relaxed),
        "origin request must not include client proxy credentials"
    );
}

async fn udp_associate_reply(proxy: SocketAddr, username: &str) -> u8 {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[5, 1, 2]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    client.write_all(&[1, username.len() as u8]).await.unwrap();
    client.write_all(username.as_bytes()).await.unwrap();
    client.write_all(&[1, b'p']).await.unwrap();
    let mut auth = [0; 2];
    client.read_exact(&mut auth).await.unwrap();
    client
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    reply[1]
}

#[tokio::test]
async fn disabled_upstream_is_not_used_and_udp_pin_is_rejected() {
    let target = echo_target().await;
    let (upstream, _) = http_proxy(None).await;
    let url = format!("http://127.0.0.1:{}", upstream.port());
    let (proxy, _store, _probes, _) =
        start_hub_configured(vec![("disabled", &url, None)], &["disabled"], true).await;
    assert!(
        !round_trip(proxy, target, "u+disabled").await,
        "disabled upstream pin must fail"
    );
    assert_eq!(udp_associate_reply(proxy, "u+disabled").await, 0x07);
}
