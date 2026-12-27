//! Who may use which exit, checked from outside.
//!
//! [`may_use`] says it once more, from README.md and SECURITY.md and not from the
//! code. Requests arrive where those of clients and devices do, and the exits
//! themselves tell who reached them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use warren_proto::{ClientReply, ClientReq, DataHello, Exit, Greeting, HubToNode, NodeId};

use super::tests::{admin_request, entry, start_admin, test_hub};
use super::{
    handle_client, handle_data_stream, mesh::Caller, Hub, ProbeOk, UpstreamRuntime,
    MAX_FOR_CLIENTS, MAX_FOR_DEVICES,
};
use crate::conn::Conn;
use crate::mux::{self, Opener};
use crate::store::{AddUpstream, Store};
use crate::upstream::{parse_line, Scheme};
use crate::wire::{read_msg, write_msg};

/// An exit as its owner sees it.
#[derive(Clone, Debug)]
struct Place {
    name: String,
    country: Option<String>,
    group: Option<String>,
    kind: Kind,
    /// Do connections through it succeed?
    works: bool,
    /// Carries all the connections it can.
    full: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Kind {
    Device { shares: bool, carries_udp: bool },
    External { enabled: bool, check_passed: bool },
}

#[derive(Clone, Debug)]
enum Who {
    /// The hub has no proxy users, so its proxy asks for no login.
    Anyone,
    LoggedIn,
    Device {
        itself: usize,
        access: bool,
    },
}

#[derive(Clone, Debug)]
enum Wish {
    Any,
    Name(String),
    Country(String),
    Group(String),
    OnlyDevices,
    OnlyExternal,
    Session(String),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Traffic {
    Tcp,
    Udp,
}

/// May this traffic leave through that exit?
fn may_use(who: &Who, wish: &Wish, traffic: Traffic, (i, exit): (usize, &Place)) -> bool {
    let is = |value: &Option<String>, wanted: &str| {
        value
            .as_ref()
            .is_some_and(|v| v.eq_ignore_ascii_case(wanted))
    };
    // "turn off 'can use the network' and it only shares its connection". And
    // going out through itself would leave from where it came.
    let asks = match who {
        Who::Device { itself, access } => *access && *itself != i,
        Who::Anyone | Who::LoggedIn => true,
    };
    let offers = match exit.kind {
        // "`warren up --no-share` keeps its internet connection to itself".
        // "UDP works through devices, not through external proxies."
        Kind::Device {
            shares,
            carries_udp,
        } => shares && (carries_udp || traffic == Traffic::Tcp),
        // They cost money, and are never for those without a login. "The hub
        // checks each proxy's health"; one that is named is used all the same.
        Kind::External {
            enabled,
            check_passed,
        } => {
            enabled
                && traffic == Traffic::Tcp
                && !matches!(who, Who::Anyone)
                && (check_passed || matches!(wish, Wish::Name(_)))
        }
    };
    let wanted = match wish {
        // "Round-robin across the entire pool (devices + external proxies)"
        Wish::Any | Wish::Session(_) => true,
        // "Pin one named exit. No fallback if it is down."
        Wish::Name(name) => exit.name.eq_ignore_ascii_case(name),
        // "any exit whose detected country matches. No fallback to other regions."
        Wish::Country(country) => is(&exit.country, country),
        Wish::Group(group) => is(&exit.group, group),
        Wish::OnlyDevices => matches!(exit.kind, Kind::Device { .. }),
        Wish::OnlyExternal => matches!(exit.kind, Kind::External { .. }),
    };
    asks && offers && wanted
}

/// A hub with exits that note who reached them.
struct World {
    hub: Arc<Hub>,
    proxy: SocketAddr,
    /// Where the external proxies are: one listener, told apart by their login.
    external: SocketAddr,
    seen: Seen,
    works: Arc<Mutex<HashMap<usize, bool>>>,
}

/// Which exits were asked for a host, in this order.
type Seen = Arc<Mutex<HashMap<String, Vec<usize>>>>;

const UDP: &str = "udp";

impl World {
    async fn new(users: bool) -> World {
        let store = Store::open(":memory:").unwrap();
        if users {
            store.add_user("u", "p").unwrap();
        }
        let ok = || async { Ok(ProbeOk::default()) };
        let mut hub = test_hub(Arc::new(store), Arc::new(move |_| Box::pin(ok())));
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Arc::get_mut(&mut hub).unwrap().udp_relay = Some(Arc::new(relay));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let serving = hub.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                client.set_nodelay(true).unwrap();
                tokio::spawn(handle_client(client, serving.clone()));
            }
        });

        let (seen, works) = (Seen::default(), Arc::new(Mutex::new(HashMap::new())));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let external = listener.local_addr().unwrap();
        let (noted, working) = (seen.clone(), works.clone());
        tokio::spawn(async move {
            while let Ok((mut hub, _)) = listener.accept().await {
                let (seen, works) = (noted.clone(), working.clone());
                tokio::spawn(async move {
                    let head = head(&mut hub).await;
                    let host = head.split([' ', ':']).nth(1).unwrap().to_string();
                    let login = head.split("Basic ").nth(1).unwrap().lines().next().unwrap();
                    let login = BASE64_STANDARD.decode(login).unwrap();
                    let login = String::from_utf8(login).unwrap();
                    let i: usize = login[1..].split(':').next().unwrap().parse().unwrap();
                    seen.lock().unwrap().entry(host).or_default().push(i);
                    let answer = match works.lock().unwrap()[&i] {
                        true => "HTTP/1.1 200 OK\r\n\r\n",
                        false => "HTTP/1.1 502 Bad Gateway\r\n\r\n",
                    };
                    let _ = hub.write_all(answer.as_bytes()).await;
                    let _ = hub.read(&mut [0]).await;
                });
            }
        });
        World {
            hub,
            proxy,
            external,
            seen,
            works,
        }
    }

    /// The link of a device, which it opens streams on.
    async fn link(&self, itself: usize) -> (Opener, mux::DriverHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let device = TcpStream::connect(listener.local_addr().unwrap());
        let (device, accepted) = tokio::join!(device, listener.accept());
        let (device, accepted) = (device.unwrap(), accepted.unwrap().0);
        device.set_nodelay(true).unwrap();
        accepted.set_nodelay(true).unwrap();
        let (mut streams, driver) = mux::server(Conn::Plain(accepted));
        let hub = self.hub.clone();
        tokio::spawn(async move {
            let _driver = driver;
            while let Some(stream) = streams.recv().await {
                let hub = hub.clone();
                tokio::spawn(async move {
                    let caller = Caller::new(key(itself), NodeId(key(itself)), key(itself));
                    let _ = handle_data_stream(stream, &caller, hub).await;
                });
            }
        });
        mux::client(Conn::Plain(device))
    }

    /// Connect device `i`, whose streams go over `link`.
    async fn join(&self, i: usize, place: &Place, conn_seq: u64, link: &Opener) {
        let Kind::Device {
            shares,
            carries_udp,
        } = place.kind
        else {
            unreachable!("not a device");
        };
        let (tx, mut asked) = mpsc::unbounded_channel();
        let mut node = entry(&key(i), conn_seq);
        node.tx = tx.clone();
        node.pubkey = key(i);
        node.name = place.name.clone();
        node.group = place.group.clone();
        node.info.lock().unwrap().country = place.country.clone();
        node.share.store(shares, Ordering::Relaxed);
        node.protocol_version = if carries_udp { 7 } else { 4 };
        if place.full {
            node.load.clients.store(MAX_FOR_CLIENTS, Ordering::Relaxed);
            node.load.devices.store(MAX_FOR_DEVICES, Ordering::Relaxed);
        }
        self.works.lock().unwrap().insert(i, place.works);
        // As the task of a link does when the hub ends it, once it gets to run.
        let (hub, shutdown) = (self.hub.clone(), node.shutdown.clone());
        let (id, seq) = (node.id.clone(), conn_seq);
        tokio::spawn(async move {
            shutdown.notified().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
            hub.remove_node(&id, seq).await;
        });
        self.hub.add_node(node).await;

        let (hub, link) = (self.hub.clone(), link.clone());
        let (seen, works) = (self.seen.clone(), self.works.clone());
        tokio::spawn(async move {
            while let Some(message) = asked.recv().await {
                let (conn_id, nonce, host) = match message {
                    HubToNode::Dial {
                        conn_id,
                        nonce,
                        host,
                        ..
                    } => (conn_id, nonce, host),
                    HubToNode::UdpOpen { conn_id, nonce } => (conn_id, nonce, UDP.into()),
                    _ => continue,
                };
                seen.lock().unwrap().entry(host).or_default().push(i);
                if !works.lock().unwrap()[&i] {
                    hub.dial_failed(&tx, conn_id, "no route".into()).await;
                    continue;
                }
                let link = link.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = mux::open(&link).await else {
                        return;
                    };
                    let hello = Greeting::Data(DataHello { conn_id, nonce });
                    let _ = write_msg(&mut stream, &hello).await;
                    let _ = stream.read(&mut [0]).await;
                });
            }
        });
    }

    /// Ask for `host`, and see whether it answers.
    async fn ask(&self, who: &Who, wish: &Wish, traffic: Traffic, host: &str) -> bool {
        let user = match wish {
            Wish::Any => "u".to_string(),
            Wish::Name(name) => format!("u+{name}"),
            Wish::Country(name) => format!("u-region-{name}"),
            Wish::Group(name) => format!("u-group-{name}"),
            Wish::OnlyDevices => "u-type-device".into(),
            Wish::OnlyExternal => "u-type-external".into(),
            Wish::Session(key) => format!("u-session-{key}"),
        };
        match (who, traffic) {
            (Who::Device { itself, .. }, _) => {
                let exit = match wish.clone() {
                    Wish::Any => Exit::Any,
                    Wish::Name(name) => Exit::Name(name),
                    Wish::Country(name) => Exit::Region(name),
                    Wish::Group(name) => Exit::Group(name),
                    _ => unreachable!("a device can't ask for that"),
                };
                let (link, _driver) = self.link(*itself).await;
                let mut stream = mux::open(&link).await.unwrap();
                let request = match traffic {
                    Traffic::Tcp => ClientReq::Tcp {
                        host: host.into(),
                        port: 443,
                        exit,
                    },
                    Traffic::Udp => ClientReq::Udp { exit },
                };
                let request = Greeting::Client(request);
                write_msg(&mut stream, &request).await.unwrap();
                matches!(read_msg(&mut stream).await, Ok(ClientReply::Ok))
            }
            (_, Traffic::Tcp) => log_in(self.proxy, &user, "p", host).await,
            (_, Traffic::Udp) => {
                let mut stream = connect(self.proxy).await;
                // With a name also where none is asked for: it holds the wish.
                stream.write_all(&[5, 1, 2]).await.unwrap();
                stream.read_exact(&mut [0; 2]).await.unwrap();
                let login = [&[1, user.len() as u8], user.as_bytes(), &[1, b'p']].concat();
                stream.write_all(&login).await.unwrap();
                stream.read_exact(&mut [0; 2]).await.unwrap();
                let associate = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
                stream.write_all(&associate).await.unwrap();
                let mut answer = [0xff; 2];
                stream.read_exact(&mut answer).await.is_ok() && answer[1] == 0
            }
        }
    }

    /// The exits that were asked for this host since the last time.
    fn seen(&self, host: &str) -> Vec<usize> {
        self.seen.lock().unwrap().remove(host).unwrap_or_default()
    }
}

fn key(i: usize) -> String {
    format!("key{i}")
}

async fn connect(proxy: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(proxy).await.unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// Connect through the proxy with a login.
async fn log_in(proxy: SocketAddr, user: &str, password: &str, host: &str) -> bool {
    let mut stream = connect(proxy).await;
    let login = BASE64_STANDARD.encode(format!("{user}:{password}"));
    let request =
        format!("CONNECT {host}:443 HTTP/1.1\r\nProxy-Authorization: Basic {login}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    head(&mut stream).await.starts_with("HTTP/1.1 200")
}

async fn head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    String::from_utf8(head).unwrap()
}

/// As the pool has it: names differ, countries and groups are shared.
fn some_place(rng: &mut StdRng, i: usize) -> Place {
    let mut named = |of: &str, names: usize| {
        let name = format!("{of}{}", rng.gen_range(0..names));
        (name != format!("{of}0")).then_some(name)
    };
    let (country, group) = (named("Country", 4), named("group", 4));
    Place {
        name: format!("exit{i}"),
        country,
        group,
        kind: match rng.gen() {
            true => Kind::Device {
                shares: rng.gen_bool(0.7),
                carries_udp: rng.gen_bool(0.7),
            },
            false => Kind::External {
                enabled: rng.gen_bool(0.7),
                check_passed: rng.gen_bool(0.7),
            },
        },
        works: rng.gen(),
        full: rng.gen_bool(0.1),
    }
}

fn some_wish(rng: &mut StdRng, who: &Who, n: usize) -> Wish {
    let kinds = if matches!(who, Who::Device { .. }) {
        4
    } else {
        7
    };
    let spelled = |name: String, rng: &mut StdRng| match rng.gen() {
        true => name.to_uppercase(),
        false => name,
    };
    match rng.gen_range(0..kinds) {
        0 => Wish::Any,
        // The last one isn't there.
        1 => Wish::Name(spelled(format!("exit{}", rng.gen_range(0..=n)), rng)),
        2 => Wish::Country(spelled(format!("Country{}", rng.gen_range(1..=4)), rng)),
        3 => Wish::Group(spelled(format!("group{}", rng.gen_range(1..=4)), rng)),
        4 => Wish::OnlyDevices,
        5 => Wish::OnlyExternal,
        _ => Wish::Session(format!("flow{}", rng.gen_range(0..3))),
    }
}

/// Requests of all kinds, one after the other, to `n` exits in every state there
/// is. Returns how many exits a single request tried at most.
async fn follow_the_rules(seed: u64, n: usize) -> usize {
    let mut rng = StdRng::seed_from_u64(seed);
    let users = rng.gen_bool(0.8);
    let world = World::new(users).await;
    let (link, _driver) = world.link(usize::MAX).await;
    let mut places: Vec<Place> = (0..n).map(|i| some_place(&mut rng, i)).collect();
    if n > 100 {
        // So that one request has to try hundreds.
        places
            .iter_mut()
            .for_each(|p| p.works = rng.gen_bool(0.002));
    }
    for (i, place) in places.iter().enumerate() {
        match place.kind {
            Kind::Device { .. } => world.join(i, place, i as u64, &link).await,
            Kind::External {
                enabled,
                check_passed,
            } => {
                let line = format!("u{i}:p@{}", world.external);
                let runtime = UpstreamRuntime::new(crate::store::StoredUpstream {
                    id: i as i64,
                    name: place.name.clone(),
                    spec: parse_line(&line, Scheme::Http).unwrap(),
                    group: place.group.clone(),
                    enabled,
                    created: 0,
                });
                runtime.exit.lock().unwrap().country = place.country.clone();
                if enabled && check_passed {
                    *runtime.status.lock().unwrap() = "healthy".into();
                }
                if place.full {
                    runtime
                        .load
                        .clients
                        .store(MAX_FOR_CLIENTS, Ordering::Relaxed);
                    runtime
                        .load
                        .devices
                        .store(MAX_FOR_DEVICES, Ordering::Relaxed);
                }
                world.works.lock().unwrap().insert(i, place.works);
                let mut upstreams = world.hub.upstreams.lock().await;
                upstreams.insert(i as i64, Arc::new(runtime));
            }
        }
    }

    let mut failed_in_a_row = vec![0; n];
    let mut stuck: HashMap<String, usize> = HashMap::new();
    let mut most = 0;
    for request in 0..40 {
        if n < 100 && rng.gen_bool(0.2) {
            let i = rng.gen_range(0..n);
            places[i].works = !places[i].works;
            world.works.lock().unwrap().insert(i, places[i].works);
        }
        let who = match rng.gen_range(0..3) {
            0 => {
                let (itself, access) = (rng.gen_range(0..n), rng.gen_bool(0.8));
                // Or one that isn't in the pool.
                let device = matches!(places[itself].kind, Kind::Device { .. });
                let itself = if device { itself } else { n };
                let store = &world.hub.store;
                store
                    .approve_node(&key(itself), &key(itself), access)
                    .unwrap();
                Who::Device { itself, access }
            }
            _ if users => Who::LoggedIn,
            _ => Who::Anyone,
        };
        let wish = some_wish(&mut rng, &who, n);
        let traffic = *[Traffic::Tcp, Traffic::Tcp, Traffic::Udp]
            .choose(&mut rng)
            .unwrap();
        let host = match traffic {
            Traffic::Tcp => format!("{request}.test"),
            Traffic::Udp => UDP.into(),
        };
        let answered = world.ask(&who, &wish, traffic, &host).await;
        let tried = world.seen(&host);
        let told = format!("seed {seed}, {who:?} wants {wish:?} for {traffic:?}, tried {tried:?}");
        let may = |i: usize| may_use(&who, &wish, traffic, (i, &places[i]));
        let could: Vec<usize> = (0..n).filter(|i| may(*i) && !places[*i].full).collect();

        for (at, i) in tried.iter().enumerate() {
            assert!(may(*i), "{:?} is not allowed: {told}", places[*i]);
            assert!(!tried[..at].contains(i), "{i} twice: {told}");
        }
        most = most.max(tried.len());
        let last_works = tried.last().is_some_and(|i| places[*i].works);
        assert_eq!(answered, last_works, "{told}");
        if traffic == Traffic::Udp {
            // One device carries all of it, so there is no second try.
            assert!(tried.len() <= 1, "{told}");
            if let (Wish::Session(key), Some(i), true) = (&wish, tried.last(), answered) {
                stuck.insert(key.clone(), *i);
            }
            continue;
        }
        // "re-use the same exit for all requests with the same KEY". Also when it
        // fails: another address in the middle would break what the session is for.
        let keeps = match &wish {
            Wish::Session(key) => stuck.get(key).copied(),
            _ => None,
        };
        if let Some(i) = keeps.filter(|i| may(*i)) {
            assert_eq!(tried, [i], "{told}");
        } else {
            if !answered {
                // "a failed connection is tried on another"
                assert_eq!(tried.len(), could.len(), "{could:?} could do it: {told}");
            }
            // "an exit that fails three times in a row is skipped until it recovers"
            if let Some(sick) = tried.iter().position(|i| failed_in_a_row[*i] >= 3) {
                for i in could.iter().filter(|i| failed_in_a_row[**i] < 3) {
                    assert!(tried[..sick].contains(i), "{i} is well: {told}");
                }
            }
        }
        if let (Wish::Session(key), Some(i), true) = (&wish, tried.last(), answered) {
            stuck.insert(key.clone(), *i);
        }
        for i in tried {
            failed_in_a_row[i] = match places[i].works {
                true => 0,
                false => failed_in_a_row[i] + 1,
            };
        }
    }
    most
}

#[tokio::test]
async fn only_exits_that_the_rules_allow_are_tried() {
    for seed in 0..60 {
        follow_the_rules(seed, 1 + seed as usize % 12).await;
    }
    // Large ones are looked through in steps: the best, 16 more, 256, the rest.
    let mut most = 0;
    for seed in 60..64 {
        most = most.max(follow_the_rules(seed, 700).await);
    }
    assert!(most > 1 + 16 + 256, "only {most} were tried");
}

/// Something that is changed over and over: a number that grows with each change,
/// and what it is now.
#[derive(Default)]
struct Fact(AtomicU64);

const OFF: u64 = 0;
const ON: u64 = 1;
const CHANGING: u64 = 2;

impl Fact {
    async fn change(&self, to: bool, change: impl std::future::Future<Output = ()>) {
        let times = self.0.load(Ordering::SeqCst) / 4 + 1;
        self.0.store(times * 4 + CHANGING, Ordering::SeqCst);
        change.await;
        self.0.store(times * 4 + to as u64, Ordering::SeqCst);
    }

    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Was it like that all the time since it was `before`?
    fn stayed(&self, before: u64, how: u64) -> bool {
        before == self.now() && before % 4 == how
    }
}

/// Exits come and go and are switched on and off, a device may use the network and
/// then may not, a login is made and removed. Meanwhile requests come from several
/// threads. One that starts after a change was confirmed never sees the old state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_change_counts_for_every_later_request() {
    const EACH: usize = 3;
    /// Asks for connections, isn't an exit.
    const ASKS: usize = 99;
    let world = Arc::new(World::new(true).await);
    let admin = start_admin(world.hub.clone()).await;
    let change = move |method: &'static str, path: String, body: String| async move {
        let answer = admin_request(admin, method, &path, &body, true, true).await;
        assert!((200..300).contains(&answer.0), "{path}: {}", answer.2);
    };
    let switch = |on: bool| format!(r#"{{"access":{on}}}"#);
    world
        .hub
        .store
        .approve_node(&key(ASKS), "asks", true)
        .unwrap();

    // Devices that come and go, that stop sharing, and that are removed; external
    // proxies that are switched off, and that are deleted; then two that ask.
    let facts: Arc<Vec<Fact>> = Arc::new((0..5 * EACH + 2).map(|_| Fact::default()).collect());
    let (login, access) = (5 * EACH, 5 * EACH + 1);
    // Requests that saw no change under way. On a busy computer it takes longer
    // until there are enough of them; a minute means that nothing moves.
    let counted = Arc::new(AtomicUsize::new(0));
    let (started, count) = (Instant::now(), counted.clone());
    let done = move || {
        let (took, counted) = (started.elapsed(), count.load(Ordering::Relaxed));
        took > Duration::from_millis(1500) && counted >= 300 || took > Duration::from_secs(60)
    };
    let mut tasks = tokio::task::JoinSet::new();
    let (link, _driver) = world.link(usize::MAX).await;
    for i in 0..5 * EACH {
        let (world, facts) = (world.clone(), facts.clone());
        world.works.lock().unwrap().insert(i, true);
        let (link, done) = (link.clone(), done.clone());
        tasks.spawn(async move {
            let mut rng = StdRng::seed_from_u64(i as u64);
            let place = Place {
                name: format!("exit{i}"),
                country: None,
                group: None,
                kind: Kind::Device {
                    shares: true,
                    carries_udp: true,
                },
                works: true,
                full: false,
            };
            let fact = &facts[i];
            let rest = |rng: &mut StdRng| Duration::from_micros(rng.gen_range(0..15_000));
            let (hub, id) = (&world.hub, NodeId(key(i)));
            let import = || {
                let spec = parse_line(&format!("u{i}:p@{}", world.external), Scheme::Http);
                let added = hub.store.add_upstream(&place.name, &spec.unwrap(), None);
                let AddUpstream::Inserted(id) = added.unwrap() else {
                    panic!("already there");
                };
                id
            };
            let mut external = 0;
            match i / EACH {
                1 => world.join(i, &place, 0, &link).await,
                3 => external = import(),
                _ => {}
            }
            for turn in 1.. {
                fact.change(true, async {
                    match i / EACH {
                        0 => world.join(i, &place, turn, &link).await,
                        1 => hub.nodes.lock().await.iter().for_each(|node| {
                            if node.id == id {
                                node.share.store(true, Ordering::Relaxed);
                            }
                        }),
                        2 => {
                            hub.store.approve_node(&key(i), &place.name, true).unwrap();
                            world.join(i, &place, turn, &link).await;
                        }
                        3 => {
                            let path = format!("/api/upstreams/{external}");
                            change("PATCH", path, r#"{"enabled":true}"#.into()).await;
                        }
                        _ => {
                            external = import();
                            hub.reload_upstreams().await.unwrap();
                        }
                    }
                })
                .await;
                tokio::time::sleep(rest(&mut rng)).await;
                if done() {
                    break;
                }
                fact.change(false, async {
                    match i / EACH {
                        0 => hub.remove_node(&id, turn).await,
                        1 => hub.nodes.lock().await.iter().for_each(|node| {
                            if node.id == id {
                                node.share.store(false, Ordering::Relaxed);
                            }
                        }),
                        2 => {
                            change(
                                "DELETE",
                                format!("/api/node-keys/{}", key(i)),
                                String::new(),
                            )
                            .await
                        }
                        3 => {
                            let path = format!("/api/upstreams/{external}");
                            change("PATCH", path, r#"{"enabled":false}"#.into()).await;
                        }
                        _ => {
                            change(
                                "DELETE",
                                format!("/api/upstreams/{external}"),
                                String::new(),
                            )
                            .await
                        }
                    }
                })
                .await;
                tokio::time::sleep(rest(&mut rng)).await;
            }
        });
    }
    for asks in [login, access] {
        let (facts, done) = (facts.clone(), done.clone());
        tasks.spawn(async move {
            let mut rng = StdRng::seed_from_u64(asks as u64);
            for turn in 0.. {
                let on = turn % 2 == 0;
                let change = async {
                    if asks == access {
                        let path = format!("/api/node-keys/{}", key(ASKS));
                        change("PATCH", path, switch(on)).await;
                    } else if on {
                        let user = r#"{"username":"guest","password":"p"}"#;
                        change("POST", "/api/users".into(), user.into()).await;
                    } else {
                        change("DELETE", "/api/users/guest".into(), String::new()).await;
                    }
                };
                facts[asks].change(on, change).await;
                if on && done() {
                    break;
                }
                let rest = Duration::from_micros(rng.gen_range(0..15_000));
                tokio::time::sleep(rest).await;
            }
        });
    }
    for client in 0..8u64 {
        let (world, facts, counted) = (world.clone(), facts.clone(), counted.clone());
        let done = done.clone();
        tasks.spawn(async move {
            let mut rng = StdRng::seed_from_u64(100 + client);
            let mut turn = 0;
            while !done() {
                turn += 1;
                let host = format!("{client}-{turn}.test");
                let wanted = rng.gen_range(0..5 * EACH);
                let wish = match rng.gen_range(0..4) {
                    0 => Wish::Any,
                    _ => Wish::Name(format!("exit{wanted}")),
                };
                let asks = match rng.gen_range(0..4) {
                    0 => Some(login),
                    1 => Some(access),
                    _ => None,
                };
                let before: Vec<u64> = facts.iter().map(Fact::now).collect();
                let answered = if asks == Some(login) {
                    let suffix = match &wish {
                        Wish::Name(name) => format!("+{name}"),
                        _ => String::new(),
                    };
                    log_in(world.proxy, &format!("guest{suffix}"), "p", &host).await
                } else {
                    let who = match asks {
                        Some(_) => Who::Device {
                            itself: ASKS,
                            access: true,
                        },
                        None => Who::LoggedIn,
                    };
                    world.ask(&who, &wish, Traffic::Tcp, &host).await
                };
                let tried = world.seen(&host);
                let stayed = |i: usize, how| facts[i].stayed(before[i], how);
                let told = format!("{wish:?} as {asks:?} tried {tried:?}: {answered}");
                for i in &tried {
                    assert!(!stayed(*i, OFF), "exit {i} was gone: {told}");
                }
                if let Some(asks) = asks.filter(|asks| stayed(*asks, OFF)) {
                    assert!(tried.is_empty() && !answered, "{asks} was off: {told}");
                }
                let mut counts = (0..5 * EACH).any(|i| stayed(i, OFF));
                if matches!(wish, Wish::Name(_)) {
                    // And what was switched on is there.
                    let on = stayed(wanted, ON) && asks.is_none_or(|asks| stayed(asks, ON));
                    assert!(!on || (answered && tried == [wanted]), "{told}");
                    counts = on || stayed(wanted, OFF);
                }
                counted.fetch_add(counts as usize, Ordering::Relaxed);
            }
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
    let counted = counted.load(Ordering::Relaxed);
    assert!(
        counted > 200,
        "only {counted} requests saw no change under way"
    );
}
