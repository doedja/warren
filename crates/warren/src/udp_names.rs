//! Where an exit sends the datagrams of a UDP relay.
//!
//! Each datagram names its destination, and a program that uses an exit gives
//! the name rather than an address. A name is looked up once and its address kept
//! for as long as it answers: a lookup per datagram would cost a round trip to
//! the resolver each, and a name with several addresses would have one
//! conversation reach a different server every time.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::task::JoinSet;
use tokio::time::{Duration, Instant};
use warren_proto::UdpDatagram;

use crate::egress::Policy;

/// Look a name up again when its address answered before and has been silent for
/// this long, and no more often than that.
const SILENT: Duration = Duration::from_secs(10);
/// The same when it never answered, as with programs that only send. And after a
/// pause of this long: the server may have moved while nobody was asking.
const KEPT: Duration = Duration::from_secs(60);
/// Don't ask again this soon about a name that couldn't be looked up.
const FAILED: Duration = Duration::from_secs(1);
/// Names remembered per relay. The one used least recently makes room.
const MAX_NAMES: usize = 256;
/// Lookups at once, datagrams kept for each, and bytes kept for all of them. What
/// is over that is lost, as datagrams are.
const MAX_LOOKUPS: usize = 32;
const MAX_WAITING: usize = 64;
const MAX_BYTES: usize = 256 * 1024;

/// When each address last answered, if it ever did. Shared with whoever receives.
#[derive(Clone, Default)]
pub struct Heard(Arc<Mutex<HashMap<IpAddr, Option<Instant>>>>);

impl Heard {
    /// An answer came from this address.
    pub fn from(&self, ip: IpAddr) {
        if let Some(at) = self.0.lock().unwrap().get_mut(&ip) {
            *at = Some(Instant::now());
        }
    }

    fn last(&self, ip: IpAddr) -> Option<Instant> {
        self.0.lock().unwrap().get(&ip).copied().flatten()
    }
}

struct Name {
    /// None until it has been looked up, and when that failed.
    ip: Option<IpAddr>,
    /// When it was last looked up, or the answer to that came.
    asked: Option<Instant>,
    /// A lookup is under way.
    asking: bool,
    used: Instant,
    /// When the first datagram since the last answer was sent.
    unanswered: Option<Instant>,
    /// Datagrams that came before the address did.
    waiting: Vec<UdpDatagram>,
}

type Found = (String, io::Result<Vec<SocketAddr>>);

pub struct Names<L> {
    lookup: L,
    policy: Policy,
    known: HashMap<String, Name>,
    /// Bytes of the datagrams that wait.
    waiting: usize,
    lookups: JoinSet<Found>,
    heard: Heard,
}

impl<L, F> Names<L>
where
    L: Fn(String) -> F,
    F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
{
    pub fn new(policy: Policy, lookup: L) -> Self {
        Names {
            lookup,
            policy,
            known: HashMap::new(),
            waiting: 0,
            lookups: JoinSet::new(),
            heard: Heard::default(),
        }
    }

    pub fn heard(&self) -> Heard {
        self.heard.clone()
    }

    /// Where a datagram goes, if that is known. Otherwise it is kept until
    /// [`Names::found`] returns it, or dropped.
    pub fn send(&mut self, datagram: UdpDatagram) -> Option<(SocketAddr, UdpDatagram)> {
        if let Ok(ip) = datagram.host.parse() {
            return self.allowed(ip, datagram);
        }
        let now = Instant::now();
        if !self.known.contains_key(&datagram.host) {
            self.make_room();
            let new = Name {
                ip: None,
                asked: None,
                asking: false,
                used: now,
                unanswered: None,
                waiting: Vec::new(),
            };
            self.known.insert(datagram.host.clone(), new);
        }
        let name = self.known.get_mut(&datagram.host)?;
        name.used = now;
        let heard = name.ip.and_then(|ip| self.heard.last(ip));
        if name.unanswered.is_none() || heard > name.unanswered {
            name.unanswered = Some(now);
        }
        let silent = name.unanswered.is_some_and(|since| now >= since + SILENT);
        let doubtful = heard.is_none_or(|at| silent || now >= at + KEPT);
        let pause = match (name.ip, heard) {
            // In case the answer never comes.
            _ if name.asking => KEPT,
            (None, _) => FAILED,
            (_, None) => KEPT,
            (_, Some(_)) => SILENT,
        };
        let due = name.asked.is_none_or(|at| now >= at + pause);
        if doubtful && due && self.lookups.len() < MAX_LOOKUPS {
            name.asking = true;
            name.asked = Some(now);
            let (host, lookup) = (datagram.host.clone(), (self.lookup)(datagram.host.clone()));
            self.lookups.spawn(async move { (host, lookup.await) });
        }
        match name.ip {
            // Also while asking again: a conversation shouldn't pause for it.
            Some(ip) => self.allowed(ip, datagram),
            None => {
                let bytes = self.waiting + datagram.data.len();
                if name.asking && name.waiting.len() < MAX_WAITING && bytes <= MAX_BYTES {
                    self.waiting = bytes;
                    name.waiting.push(datagram);
                }
                None
            }
        }
    }

    /// Wait for a lookup to finish. Returns the datagrams that waited for it.
    /// Never returns while there is none to wait for.
    pub async fn found(&mut self) -> Vec<(SocketAddr, UdpDatagram)> {
        let (host, addrs) = loop {
            match self.lookups.join_next().await {
                Some(Ok(found)) => break found,
                // A lookup that panicked: as if the datagrams had been lost.
                Some(Err(_)) => {}
                None => std::future::pending().await,
            }
        };
        let Some(name) = self.known.get_mut(&host) else {
            return Vec::new();
        };
        name.asking = false;
        let now = Instant::now();
        name.asked = Some(now);
        // When this lookup failed, one that was found before is the best guess.
        if let Ok(addrs) = addrs {
            let mut ips = addrs.iter().map(|addr| addr.ip());
            // Stay with a server that answered before, if it is still one of them and
            // hasn't been silent for long.
            let same = name.ip.filter(|old| {
                let lost = name.unanswered.is_some_and(|since| now >= since + KEPT);
                let answered = self.heard.last(*old).is_some() && !lost;
                answered && ips.clone().any(|ip| ip == *old)
            });
            let ok = |ip: &IpAddr| self.policy.check(*ip).is_ok();
            let new = same.filter(ok).or_else(|| ips.find(ok));
            if new != name.ip {
                name.unanswered = None;
            }
            name.ip = new;
            if let Some(ip) = new {
                self.heard.0.lock().unwrap().entry(ip).or_default();
            }
        }
        let waiting = std::mem::take(&mut name.waiting);
        self.waiting -= size(&waiting);
        let Some(ip) = name.ip else {
            return Vec::new();
        };
        self.forget_addresses();
        let sent = waiting.into_iter();
        sent.filter_map(|datagram| self.allowed(ip, datagram))
            .collect()
    }

    fn allowed(&self, ip: IpAddr, datagram: UdpDatagram) -> Option<(SocketAddr, UdpDatagram)> {
        // Every time: what is this computer's own address can change.
        self.policy.check(ip).ok()?;
        Some((SocketAddr::new(ip, datagram.port), datagram))
    }

    fn make_room(&mut self) {
        if self.known.len() < MAX_NAMES {
            return;
        }
        let first = self.known.iter().min_by_key(|(_, name)| name.used);
        if let Some(host) = first.map(|(host, _)| host.clone()) {
            let gone = self.known.remove(&host);
            self.waiting -= gone.map_or(0, |name| size(&name.waiting));
        }
    }

    /// Now and then, those that no name leads to any more.
    fn forget_addresses(&self) {
        let mut heard = self.heard.0.lock().unwrap();
        if heard.len() > MAX_NAMES {
            let known = |ip: &IpAddr| self.known.values().any(|name| name.ip == Some(*ip));
            heard.retain(|ip, _| known(ip));
        }
    }
}

fn size(datagrams: &[UdpDatagram]) -> usize {
    datagrams.iter().map(|datagram| datagram.data.len()).sum()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use tokio::time::{advance, sleep, timeout};

    use super::*;

    fn to(host: &str, data: u8) -> UdpDatagram {
        UdpDatagram {
            host: host.into(),
            port: 443,
            data: vec![data],
        }
    }

    /// A resolver that takes a second and gives another address every time, as
    /// those of big sites do. Counts how often it was asked.
    fn rotating(policy: Policy) -> (Arc<AtomicU8>, Names<impl Fn(String) -> Lookup>) {
        let asked = Arc::new(AtomicU8::new(0));
        let count = asked.clone();
        let lookup = move |host: String| -> Lookup {
            let nth = count.fetch_add(1, Ordering::Relaxed) + 1;
            Box::pin(async move {
                sleep(Duration::from_secs(1)).await;
                match host.as_str() {
                    "nowhere.example" => Err(io::ErrorKind::NotFound.into()),
                    "home.example" => Ok(vec![([192, 168, 0, nth], 0).into()]),
                    "moves.example" if nth > 1 => Ok(vec![([127, 0, 0, 1], 0).into()]),
                    _ => Ok(vec![([1, 1, 1, nth], 0).into()]),
                }
            })
        };
        (asked, Names::new(policy, lookup))
    }
    type Lookup = futures::future::BoxFuture<'static, io::Result<Vec<SocketAddr>>>;

    fn addr(last: u8) -> SocketAddr {
        ([1, 1, 1, last], 443).into()
    }

    #[tokio::test(start_paused = true)]
    async fn a_conversation_takes_one_lookup_and_stays_with_one_server() {
        let (asked, mut names) = rotating(Policy::default());
        for n in 0..3 {
            assert_eq!(names.send(to("a.example", n)), None);
        }
        // Others don't wait for it.
        assert_eq!(names.send(to("9.9.9.9", 7)).unwrap().0.port(), 443);
        let waited = names.found().await;
        let expected = [0, 1, 2].map(|n| (addr(1), to("a.example", n)));
        assert_eq!(waited, expected);
        // For as long as it answers.
        for _ in 0..10 {
            advance(KEPT - Duration::from_secs(1)).await;
            names.heard().from(addr(1).ip());
            assert_eq!(names.send(to("a.example", 9)).unwrap().0, addr(1));
        }
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_pause_a_conversation_goes_on_with_the_same_server() {
        let turn = Arc::new(AtomicU8::new(0));
        let lookup = move |_| {
            // The same two every time, each first in turn.
            let mut both = vec![addr(1), addr(2)];
            both.rotate_left(turn.fetch_add(1, Ordering::Relaxed) as usize % 2);
            std::future::ready(Ok(both))
        };
        let mut names = Names::new(Policy::default(), lookup);
        names.send(to("a.example", 0));
        names.found().await;
        names.heard().from(addr(1).ip());
        advance(2 * KEPT).await;
        assert_eq!(names.send(to("a.example", 1)).unwrap().0, addr(1));
        names.found().await;
        assert_eq!(names.send(to("a.example", 2)).unwrap().0, addr(1));
        // Once it stops answering, whichever comes first is as good, but not at once.
        for (pause, expected) in [(SILENT, [1, 1]), (SILENT, [1, 1]), (KEPT, [1, 2])] {
            for expected in expected {
                advance(pause).await;
                names.send(to("a.example", 3));
                names.found().await;
                assert_eq!(names.send(to("a.example", 4)).unwrap().0, addr(expected));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_gone_silent_is_looked_up_again() {
        let (asked, mut names) = rotating(Policy::default());
        names.send(to("a.example", 0));
        names.found().await;
        advance(KEPT).await;
        // Still the old address until the new one is known.
        for _ in 0..3 {
            assert_eq!(names.send(to("a.example", 1)).unwrap().0, addr(1));
        }
        assert_eq!(names.found().await, []);
        assert_eq!(names.send(to("a.example", 1)).unwrap().0, addr(2));
        assert_eq!(asked.load(Ordering::Relaxed), 2);
    }

    /// Lets a second pass, and all lookups that finish in it.
    async fn a_second<L, F>(names: &mut Names<L>)
    where
        L: Fn(String) -> F,
        F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    {
        let all = async {
            loop {
                names.found().await;
            }
        };
        let _ = timeout(Duration::from_secs(1), all).await;
    }

    /// Sends every second for `secs`. The server answers at `at`, and nowhere else.
    /// Returns when the first datagram went to `then`.
    async fn until_it_moves<L, F>(names: &mut Names<L>, secs: u64, at: u8, then: u8) -> Option<u64>
    where
        L: Fn(String) -> F,
        F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    {
        let mut moved = None;
        for sec in 0..secs {
            if let Some((to, _)) = names.send(to("a.example", 0)) {
                if to == addr(at) {
                    names.heard().from(to.ip());
                }
                if to == addr(then) {
                    moved = moved.or(Some(sec));
                }
            }
            a_second(names).await;
        }
        moved
    }

    /// A server that is at 1.1.1.1 until told to move, and how often it was asked for.
    fn moving() -> (Arc<AtomicU8>, Arc<AtomicU8>, impl Fn(String) -> Lookup) {
        let (place, asked) = (Arc::new(AtomicU8::new(1)), Arc::new(AtomicU8::new(0)));
        let (at, count) = (place.clone(), asked.clone());
        let lookup = move |_| -> Lookup {
            count.fetch_add(1, Ordering::Relaxed);
            let found = match at.load(Ordering::Relaxed) {
                0 => Err(io::ErrorKind::NotFound.into()),
                at => Ok(vec![addr(at)]),
            };
            Box::pin(std::future::ready(found))
        };
        (place, asked, lookup)
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_moves_is_found_again() {
        let (place, asked, lookup) = moving();
        let mut names = Names::new(Policy::default(), lookup);
        until_it_moves(&mut names, 100, 1, 1).await;
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        // The name leads elsewhere, but the old address goes on answering.
        place.store(2, Ordering::Relaxed);
        assert_eq!(until_it_moves(&mut names, 100, 1, 2).await, None);
        // Now it is silent.
        let moved = until_it_moves(&mut names, 100, 2, 2).await.unwrap();
        assert!((10..=11).contains(&moved), "{moved}");
        // The name is gone, and the server silent: nowhere better to send to.
        place.store(0, Ordering::Relaxed);
        assert_eq!(until_it_moves(&mut names, 100, 9, 1).await, None);
        // Until it comes back somewhere.
        place.store(3, Ordering::Relaxed);
        let moved = until_it_moves(&mut names, 100, 3, 3).await.unwrap();
        assert!(moved <= 11, "{moved}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_program_that_only_sends_costs_one_lookup_a_minute() {
        let (_, asked, lookup) = moving();
        let mut names = Names::new(Policy::default(), lookup);
        until_it_moves(&mut names, 600, 9, 9).await;
        let asked = asked.load(Ordering::Relaxed);
        assert!((9..=11).contains(&asked), "{asked}");
    }

    #[tokio::test(start_paused = true)]
    async fn names_in_use_stay_and_the_others_make_room() {
        let (_, _, lookup) = moving();
        let mut names = Names::new(Policy::default(), lookup);
        // An hour of a new name every second, beside one conversation.
        for n in 0..3600 {
            names.send(to("a.example", 0));
            names.send(to(&format!("{n}.example"), 0));
            a_second(&mut names).await;
            assert!(names.known.contains_key("a.example"));
            assert!(names.known.len() <= MAX_NAMES);
            assert!(names.heard.0.lock().unwrap().len() <= MAX_NAMES + 1);
            assert!(names.lookups.len() <= MAX_LOOKUPS);
        }
        assert!(!names.known.contains_key("3000.example"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_is_not_found_is_left_alone_for_a_while() {
        let (asked, mut names) = rotating(Policy::default());
        names.send(to("nowhere.example", 0));
        assert_eq!(names.found().await, []);
        for _ in 0..3 {
            assert_eq!(names.send(to("nowhere.example", 1)), None);
        }
        let nothing = timeout(Duration::from_secs(2), names.found()).await;
        assert!(nothing.is_err(), "asked again at once");
        advance(FAILED).await;
        names.send(to("nowhere.example", 2));
        names.found().await;
        assert_eq!(asked.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_policy_is_asked_about_the_address() {
        let shields = Policy {
            share: true,
            shields_up: true,
        };
        let (_, mut names) = rotating(shields);
        assert_eq!(names.send(to("192.168.0.1", 0)), None);
        names.send(to("home.example", 0));
        names.send(to("a.example", 0));
        let waited = [names.found().await, names.found().await].concat();
        assert_eq!(waited, [(addr(2), to("a.example", 0))]);
        assert_eq!(names.send(to("home.example", 1)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_moves_somewhere_private_is_refused_from_then_on() {
        let shields = Policy {
            share: true,
            shields_up: true,
        };
        let (_, mut names) = rotating(shields);
        names.send(to("moves.example", 0));
        assert_eq!(names.found().await.len(), 1);
        advance(KEPT).await;
        assert!(names.send(to("moves.example", 1)).is_some());
        names.found().await;
        for _ in 0..3 {
            assert_eq!(names.send(to("moves.example", 2)), None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_remembered_is_bounded() {
        let (asked, mut names) = rotating(Policy::default());
        for n in 0..200 {
            names.send(to("a.example", n));
            names.send(to(&format!("{n}.example"), 0));
        }
        assert_eq!(asked.load(Ordering::Relaxed), MAX_LOOKUPS as u8);
        assert_eq!(names.found().await.len(), MAX_WAITING);
        for n in 0..2 * MAX_NAMES {
            names.send(to(&format!("{n}.other"), 0));
        }
        assert_eq!(names.known.len(), MAX_NAMES);
    }

    #[tokio::test(start_paused = true)]
    async fn large_datagrams_that_wait_dont_fill_the_memory() {
        let (_, mut names) = rotating(Policy::default());
        let large = |host: String| UdpDatagram {
            data: vec![0; 60_000],
            ..to(&host, 0)
        };
        for n in 0..3 * MAX_NAMES {
            names.send(large(format!("{n}.example")));
            names.send(large(format!("{n}.example")));
            assert!(names.waiting <= MAX_BYTES);
            let waiting = names.known.values().map(|name| size(&name.waiting));
            assert_eq!(names.waiting, waiting.sum::<usize>());
        }
        // Once they are gone, there is room again. Names whose datagrams didn't fit are
        // being looked up too, with nothing waiting for the answer.
        while !names.lookups.is_empty() {
            names.found().await;
        }
        assert_eq!(names.waiting, 0);
        names.send(large("a.example".into()));
        assert_eq!(names.found().await.len(), 1);
        assert_eq!(names.waiting, 0);
    }
}
