//! The warren service on a device, driven the way the `warren` command does it.

mod common;

use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use common::{echo, hub, round_trip, Hub};
use warren::daemon::{self, Stop};
use warren::ipc::{Client, Interface, Request, Status};
use warren::link::LinkState;
use warren::settings::{Change, Join, Paths};

/// A running service with its files in a directory of its own.
struct Service {
    paths: Paths,
    stop: watch::Sender<bool>,
    done: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Service {
    fn start(name: &str, system: bool) -> Service {
        let dir = std::env::temp_dir().join(format!("warren-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Service::run(dir, system)
    }

    fn run(dir: PathBuf, system: bool) -> Service {
        let paths = Paths {
            socket: dir.join("control"),
            dir,
            system,
        };
        let (stop, stopped) = watch::channel(false);
        let done = tokio::spawn(daemon::run(paths.clone(), stopped, Stop::AtOnce));
        Service { paths, stop, done }
    }

    async fn client(&self) -> Client {
        for _ in 0..100 {
            if let Ok(client) = Client::at(&self.paths).await {
                return client;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("the service never opened its control socket");
    }

    async fn call(&self, request: Request) -> anyhow::Result<()> {
        self.client().await.call(request).await.map(|_| ())
    }

    async fn up(&self, hub: &Hub, token: Option<&str>) {
        let join = Join {
            hub: hub.node_addr.to_string(),
            token: token.map(Into::into),
            tls: false,
            fingerprint: None,
        };
        let change = Change {
            join: Some(join),
            name: Some("laptop".into()),
            ..Change::default()
        };
        self.call(Request::Up(change)).await.unwrap();
    }

    /// Wait for the status to look a certain way.
    async fn until(&self, what: &str, looks: impl Fn(&Status) -> bool) -> Status {
        let mut last = None;
        let poll = async {
            loop {
                let status = self.client().await.status().await.unwrap();
                if looks(&status) {
                    return status;
                }
                last = Some(status);
                sleep(Duration::from_millis(50)).await;
            }
        };
        match timeout(Duration::from_secs(30), poll).await {
            Ok(status) => status,
            Err(_) => panic!("never saw: {what}. Last status: {last:?}"),
        }
    }

    async fn online(&self) -> Status {
        self.until("online", |s| s.link == LinkState::Online).await
    }

    async fn stop(self) -> PathBuf {
        self.stop.send(true).unwrap();
        self.done.await.unwrap().unwrap();
        self.paths.dir
    }
}

/// Ask the local proxy for a tunnel. Returns the stream after the response head,
/// and the head with whatever explanation follows a refusal.
async fn tunnel(status: &Status, user: &str, host: &str, port: u16) -> (TcpStream, String) {
    let proxy = status.proxy.as_deref().expect("no local proxy");
    let address = proxy.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(address).await.unwrap();
    let login = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:"))
    };
    let head = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic {login}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let mut head = String::from_utf8(head).unwrap();
    if !head.contains(" 200 ") {
        stream.read_to_string(&mut head).await.unwrap();
    }
    (stream, head)
}

#[tokio::test]
async fn joins_with_an_approval_and_comes_back_by_itself() {
    let hub = hub().await;
    let service = Service::start("join", false);
    let reason = service.call(Request::Up(Change::default())).await;
    assert!(reason.unwrap_err().to_string().contains("which hub?"));

    service.up(&hub, None).await;
    let waiting = |s: &Status| matches!(s.link, LinkState::Waiting { .. });
    service.until("waiting for approval", waiting).await;
    let (key, name, ..) = hub.store.list_pending().unwrap().remove(0);
    assert_eq!(name, "laptop");
    hub.store.approve_node(&key, &name, true).unwrap();
    let status = service.online().await;
    assert_eq!(status.network.unwrap().me.name, "laptop");
    assert!(matches!(status.interface, Interface::Unavailable { .. }));

    service.call(Request::Down).await.unwrap();
    service.until("down", |s| s.link == LinkState::Off).await;
    service.call(Request::Up(Change::default())).await.unwrap();
    service.online().await;

    // After a restart it needs no orders.
    let service = Service::run(service.stop().await, false);
    service.online().await;

    service.call(Request::Leave).await.unwrap();
    assert!(hub.store.list_nodes().unwrap().is_empty());
    let status = service.client().await.status().await.unwrap();
    assert_eq!((status.hub, status.link), (None, LinkState::Off));
    std::fs::remove_dir_all(service.stop().await).unwrap();
}

#[tokio::test]
async fn the_local_proxy_and_dial_reach_devices() {
    let (hub, port) = (hub().await, echo().await);
    let _home = hub.device("home").await;
    let service = Service::start("proxy", false);
    service.up(&hub, Some("secret")).await;
    let status = service.online().await;

    for (user, host) in [("", "home.warren"), ("home", "127.0.0.1")] {
        let (mut stream, head) = tunnel(&status, user, host, port).await;
        assert!(head.contains(" 200 "), "{head}");
        round_trip(&mut stream).await;
    }
    let (_, head) = tunnel(&status, "", "nas.warren", port).await;
    assert!(head.contains("no device called 'nas'"), "{head}");
    let (_, head) = tunnel(&status, "mars", "example.com", 80).await;
    assert!(head.contains("'mars'"), "{head}");

    let dial = |host: &str| Request::Dial {
        host: host.into(),
        port,
    };
    let (_, mut stream) = service.client().await.call(dial("Home")).await.unwrap();
    round_trip(&mut stream).await;
    let refused = service.client().await.call(dial("nas")).await;
    assert_eq!(refused.err().unwrap().to_string(), "no device called 'nas'");
    std::fs::remove_dir_all(service.stop().await).unwrap();
}

#[tokio::test]
async fn an_exit_that_goes_away_is_not_replaced_by_the_own_connection() {
    let hub = hub().await;
    let home = hub.device("home").await;
    let service = Service::start("exit", false);
    service.up(&hub, Some("secret")).await;
    service.online().await;

    let unknown = service.call(Request::Use(Some("mars".into()))).await;
    assert!(unknown.unwrap_err().to_string().contains("'mars'"));
    let home_exit = Request::Use(Some("home".into()));
    service.call(home_exit).await.unwrap();
    home.stop.send(true).unwrap();
    let status = service
        .until("home offline", |s| {
            let network = s.network.as_ref();
            network.is_some_and(|n| n.peers.iter().any(|p| p.name == "home" && !p.online))
        })
        .await;
    let (_, head) = tunnel(&status, "", "203.0.113.1", 80).await;
    assert!(head.contains("home is offline"), "{head}");

    service.call(Request::Use(None)).await.unwrap();
    assert_eq!(service.client().await.status().await.unwrap().exit, None);
    std::fs::remove_dir_all(service.stop().await).unwrap();
}

/// What the menu lives on.
#[tokio::test]
async fn watching_shows_changes_as_they_happen() {
    let hub = hub().await;
    let service = Service::start("watch", false);
    let (seen, mut sees) = tokio::sync::mpsc::unbounded_channel();
    let ask = std::sync::Arc::new(tokio::sync::Notify::new());
    let watching = {
        let (client, ask) = (service.client().await, ask.clone());
        tokio::spawn(async move { client.watch(|s| drop(seen.send(s)), &ask).await })
    };
    // Well before the regular look at who else is there.
    let mut until = async |what: &str, looks: fn(&Status) -> bool| {
        let next = async {
            loop {
                let status = sees.recv().await.expect("still watching");
                if looks(&status) {
                    return status;
                }
            }
        };
        let seen = timeout(Duration::from_secs(10), next).await;
        seen.unwrap_or_else(|_| panic!("never saw: {what}"))
    };
    until("how it is now", |s| s.link == LinkState::Off).await;

    service.up(&hub, Some("secret")).await;
    let status = until("online", |s| s.link == LinkState::Online).await;
    let dashboard = status.dashboard.as_deref();
    assert_eq!(dashboard, Some("https://warren.example.com"));
    let exit = Request::Use(Some("any".into()));
    service.call(exit).await.unwrap();
    until("the exit", |s| s.exit.is_some()).await;
    service.call(Request::Down).await.unwrap();
    until("down", |s| s.link == LinkState::Off).await;
    // Nothing changed, but someone wants to know.
    ask.notify_one();
    until("an answer", |s| s.link == LinkState::Off).await;

    watching.abort();
    std::fs::remove_dir_all(service.stop().await).unwrap();
}

#[tokio::test]
async fn a_taken_name_is_reported() {
    let hub = hub().await;
    let _other = hub.device("laptop").await;
    let service = Service::start("name", false);
    service.up(&hub, Some("secret")).await;
    let taken = |s: &Status| matches!(&s.link, LinkState::Failed { reason } if reason.contains("already called 'laptop'"));
    service.until("the name is taken", taken).await;
    std::fs::remove_dir_all(service.stop().await).unwrap();
}

#[cfg(target_os = "linux")]
const ROUTES: &str = "ip -6 rule; ip -6 route; ip -6 addr";
#[cfg(target_os = "macos")]
const ROUTES: &str = "netstat -rnf inet6; ifconfig; route -n get -inet6 2606:4700:4700::1111";
#[cfg(windows)]
const ROUTES: &str = "netsh interface ipv6 show route; netsh interface ipv6 show address";

/// Run a few commands and return what they said.
fn shell(commands: &str) -> String {
    let (shell, flag) = if cfg!(windows) {
        ("powershell", "-Command")
    } else {
        ("sh", "-c")
    };
    let done = std::process::Command::new(shell)
        .args([flag, commands])
        .output()
        .unwrap();
    String::from_utf8_lossy(&[done.stdout, done.stderr].concat()).into_owned()
}

/// Add an IPv6 address and default route to this computer, or remove them. Is there
/// a way out for IPv6 now?
async fn ipv6(on: bool) -> bool {
    let (add, remove) = if cfg!(target_os = "linux") {
        (
            "ip link add dummy6 type dummy && ip link set dummy6 up && \
             ip addr add 2001:db8:77::2/64 dev dummy6 nodad && \
             ip route add default via 2001:db8:77::1 dev dummy6",
            "ip link del dummy6",
        )
    } else if cfg!(target_os = "macos") {
        (
            "ifconfig en0 inet6 2001:db8:77::2 prefixlen 64 alias && \
             route -n add -inet6 default 2001:db8:77::1",
            "route -n delete -inet6 default 2001:db8:77::1; \
             ifconfig en0 inet6 2001:db8:77::2 -alias",
        )
    } else {
        (
            "$i = (Get-NetRoute 0.0.0.0/0 | Select-Object -First 1).ifIndex; \
             New-NetIPAddress -InterfaceIndex $i -IPAddress 2001:db8:77::2 -PrefixLength 64 \
             -DefaultGateway 2001:db8:77::1 -PolicyStore ActiveStore",
            "Remove-NetRoute -DestinationPrefix ::/0 -NextHop 2001:db8:77::1 -Confirm:$false; \
             Remove-NetIPAddress -IPAddress 2001:db8:77::2 -Confirm:$false",
        )
    };
    let said = shell(if on { add } else { remove });
    for _ in 0..50 {
        // The address takes a moment to be ready.
        if warren::net::ipv6_gets_out() == on {
            return on;
        }
        sleep(Duration::from_millis(100)).await;
    }
    // Some machines can't have any. Ours for testing all can.
    assert!(!on || std::env::var_os("CI").is_none(), "no IPv6: {said}");
    !on
}

/// Changes this computer's network settings for a few seconds, so only on
/// request: as root, `cargo test --test service -- --ignored`. Needs internet.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, and changes this computer's network settings"]
async fn the_interface_carries_every_program() {
    const OUTSIDE: &str = "example.com";
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warren=debug")
        .try_init();
    let connect = |host: String, port: u16| async move {
        timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
    };
    let (hub, port) = (hub().await, echo().await);
    let _home = hub.device("home").await;
    let service = Service::start("interface", true);
    service.up(&hub, Some("secret")).await;
    let status = service
        .until("the interface", |s| s.interface != Interface::Off)
        .await;
    assert!(
        matches!(status.interface, Interface::On { .. }),
        "{status:?}"
    );
    let network = status.network.unwrap();
    let own = std::net::IpAddr::from(network.me.ip.unwrap());

    for host in [
        "home.warren".to_string(),
        network.peers[0].ip.unwrap().to_string(),
    ] {
        let mut stream = connect(host.clone(), port)
            .await
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        round_trip(&mut stream).await;
        assert_eq!(stream.local_addr().unwrap().ip(), own);
    }
    connect("home.warren".into(), 1).await.unwrap_err();
    // Everything else is left alone.
    let direct = connect(OUTSIDE.into(), 80).await.unwrap();
    assert_ne!(direct.local_addr().unwrap().ip(), own);

    // Give this computer IPv6 (that leads nowhere), so that it has to be stopped.
    let has_ipv6 = ipv6(true).await;

    let home_exit = Request::Use(Some("home".into()));
    service.call(home_exit).await.unwrap();
    sleep(Duration::from_secs(4)).await;
    let mut stream = connect(OUTSIDE.into(), 80).await.unwrap();
    assert_eq!(stream.local_addr().unwrap().ip(), own, "it went around");
    let request = format!("GET / HTTP/1.0\r\nHost: {OUTSIDE}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = [0; 5];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/");
    // Exits carry IPv4, so IPv6 must not go around them. (Windows can only lose
    // it, not refuse it; it isn't offered any IPv6 addresses either.)
    assert!(!warren::net::ipv6_gets_out(), "{}", shell(ROUTES));
    let v6 = connect("2606:4700:4700::1111".into(), 443).await;
    let v6 = v6.unwrap_err().kind();
    assert!(
        cfg!(windows) || v6 != std::io::ErrorKind::TimedOut,
        "{}",
        shell(ROUTES)
    );

    // After a restart that can't reach the hub, traffic waits for the exit too.
    let dir = service.stop().await;
    let settings = dir.join("device.json");
    let saved = std::fs::read_to_string(&settings).unwrap();
    let gone = saved.replace(&hub.node_addr.to_string(), "127.0.0.1:1");
    assert_ne!(saved, gone);
    std::fs::write(&settings, gone).unwrap();
    let service = Service::run(dir, true);
    let on = |s: &Status| matches!(s.interface, Interface::On { .. });
    service.until("the interface without a hub", on).await;
    for host in [OUTSIDE, "1.1.1.1"] {
        connect(host.into(), 80).await.expect_err("it went around");
    }

    service.call(Request::Use(None)).await.unwrap();
    sleep(Duration::from_secs(4)).await;
    assert_eq!(warren::net::ipv6_gets_out(), has_ipv6, "{}", shell(ROUTES));
    ipv6(false).await;
    let direct = connect(OUTSIDE.into(), 80).await.unwrap();
    assert_ne!(direct.local_addr().unwrap().ip(), own);

    std::fs::remove_dir_all(service.stop().await).unwrap();
    let after = connect(OUTSIDE.into(), 80).await.unwrap();
    assert_ne!(after.local_addr().unwrap().ip(), own);
    connect("home.warren".into(), port).await.unwrap_err();
}

/// Anyone may create a directory where the service keeps its files on Windows.
#[cfg(windows)]
#[test]
#[ignore = "needs an administrator"]
fn a_directory_someone_else_made_is_not_trusted() {
    let dir = std::env::temp_dir().join(format!("warren-planted-{}", std::process::id()));
    let (file, other) = (dir.join("device.json"), dir.with_extension("other"));
    let run = |program: &str, args: &[&str]| {
        let done = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap();
        assert!(done.status.success(), "{program} {args:?}: {done:?}");
        String::from_utf8_lossy(&done.stdout).into_owned()
    };
    let at = dir.to_str().unwrap();
    let only_admins = |path: &std::path::Path| {
        let rights = run("icacls", &[path.to_str().unwrap()]);
        assert!(rights.contains("SYSTEM"), "{rights}");
        assert_eq!(rights.matches("(F)").count(), 2, "{rights}");
        assert_eq!(rights.matches(":(").count(), 2, "{rights}");
    };

    std::fs::create_dir(&dir).unwrap();
    std::fs::write(&file, "{}").unwrap();
    run("icacls", &[at, "/grant", "*S-1-1-0:(OI)(CI)F"]);
    run("icacls", &[at, "/setowner", "*S-1-5-32-545"]);
    warren::service::protect(&dir).unwrap();
    assert!(!file.exists());
    only_admins(&dir);

    // It is ours by now, so it stays, and is closed again if need be.
    std::fs::write(&file, "{}").unwrap();
    run("icacls", &[at, "/grant", "*S-1-1-0:(OI)(CI)F"]);
    warren::service::protect(&dir).unwrap();
    only_admins(&dir);
    only_admins(&file);
    std::fs::remove_dir_all(&dir).unwrap();

    // One that leads elsewhere isn't followed.
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("kept"), "").unwrap();
    let elsewhere = other.to_str().unwrap();
    run("cmd", &["/C", "mklink", "/J", at, elsewhere]);
    warren::service::protect(&dir).unwrap();
    std::fs::write(&file, "{}").unwrap();
    assert!(other.join("kept").exists() && !other.join("device.json").exists());
    only_admins(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&other).unwrap();
}
