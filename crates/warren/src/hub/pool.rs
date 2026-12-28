//! Which exit a request leaves through.
//!
//! There can be thousands of exits, and this runs for every connection. So the
//! exits are looked at where they are, and only the one that is tried is copied.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::Mutex as StdMutex;

use warren_proto::NodeId;

use super::{
    effective_fails, host_fail_count, mesh, route_rank, unix_now, upstream_snap, ExitId, ExitSnap,
    For, Hub, Load, NodeEntry, Route, UpstreamRuntime, UNHEALTHY_AT,
};
use crate::countries::Country;

/// The exits a request may use.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Wanted {
    pub which: Which,
    pub devices: bool,
    pub external: bool,
    /// Never this one: the device that asks.
    pub not: Option<NodeId>,
    /// What to answer if there is none.
    pub nobody: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Which {
    Any,
    /// Also an external proxy that isn't known to work.
    Named(String),
    /// The one with this name, which a session used before, or any if it is gone.
    Again(String),
    Region(Country),
    Group(String),
}

impl Wanted {
    pub fn all(which: Which) -> Wanted {
        Wanted {
            which,
            devices: true,
            external: true,
            not: None,
            nobody: "no exit is available".into(),
        }
    }

    fn device(&self, node: &NodeEntry) -> bool {
        self.devices
            && node.share.load(Ordering::Relaxed)
            && self.not.as_ref() != Some(&node.id)
            && match &self.which {
                Which::Any | Which::Again(_) => true,
                Which::Named(name) => same(Some(&node.name), name),
                Which::Region(country) => {
                    let place = node.info.lock().unwrap();
                    place.country.as_deref().is_some_and(|it| country.is(it))
                }
                Which::Group(group) => same(node.group.as_deref(), group),
            }
    }

    /// External proxies join the pool once a check has succeeded, and leave it
    /// when checks fail or they are switched off. By name, only the last counts.
    fn external(&self, runtime: &UpstreamRuntime) -> bool {
        if !self.external {
            return false;
        }
        if let Which::Named(name) = &self.which {
            let stored = runtime.stored.lock().unwrap();
            return stored.enabled && same(Some(&stored.name), name);
        }
        matches!(
            runtime.status.lock().unwrap().as_str(),
            "healthy" | "degraded"
        ) && match &self.which {
            Which::Region(country) => {
                let place = runtime.exit.lock().unwrap();
                place.country.as_deref().is_some_and(|it| country.is(it))
            }
            Which::Group(group) => same(runtime.stored.lock().unwrap().group.as_deref(), group),
            Which::Any | Which::Again(_) | Which::Named(_) => true,
        }
    }
}

fn same(name: Option<&str>, wanted: &str) -> bool {
    name.is_some_and(|name| name.eq_ignore_ascii_case(wanted))
}

/// An exit where the hub keeps it.
#[derive(Clone, Copy)]
pub(super) enum Live<'a> {
    Device(&'a NodeEntry),
    External(&'a UpstreamRuntime),
}

/// Lower goes first, see [`route_rank`].
pub(super) type Rank = (bool, bool, (bool, u32), u32, u32);

impl Live<'_> {
    pub fn snap(&self) -> ExitSnap {
        match self {
            Live::Device(node) => node.snap(),
            Live::External(runtime) => {
                let stored = runtime.stored.lock().unwrap().clone();
                upstream_snap(runtime, stored, None)
            }
        }
    }

    fn id(&self) -> ExitId {
        match self {
            Live::Device(node) => ExitId::Node(node.id.clone()),
            Live::External(runtime) => ExitId::Upstream(runtime.stored.lock().unwrap().id),
        }
    }

    fn is_called(&self, name: &str) -> bool {
        match self {
            Live::Device(node) => same(Some(&node.name), name),
            Live::External(runtime) => same(Some(&runtime.stored.lock().unwrap().name), name),
        }
    }

    #[allow(clippy::type_complexity)]
    fn health(
        &self,
    ) -> (
        &AtomicU32,
        &AtomicI64,
        &StdMutex<HashMap<String, u32>>,
        &Load,
    ) {
        match self {
            Live::Device(n) => (&n.fails, &n.last_fail, &n.host_fails, &n.load),
            Live::External(r) => (&r.fails, &r.last_fail, &r.host_fails, &r.load),
        }
    }

    fn fails(&self, now: i64) -> u32 {
        let (fails, last_fail, ..) = self.health();
        match fails.load(Ordering::Relaxed) {
            0 => 0,
            fails => effective_fails(fails, last_fail.load(Ordering::Relaxed), now),
        }
    }

    /// The best rank it can have, which leaves out what failed for this host.
    fn rank_at_best(&self, whom: For, now: i64) -> Rank {
        route_rank(self.fails(now), 0, self.health().3.rank(whom))
    }

    fn rank(&self, host: &str, whom: For, now: i64) -> Rank {
        let (.., host_fails, load) = self.health();
        route_rank(
            self.fails(now),
            host_fail_count(host_fails, host),
            load.rank(whom),
        )
    }
}

/// The first of the exits with the lowest rank.
fn best<'a>(
    exits: impl Iterator<Item = &'a Live<'a>>,
    host: &str,
    whom: For,
    now: i64,
) -> Option<&'a Live<'a>> {
    let mut best: Option<(Rank, &Live)> = None;
    for exit in exits {
        // Seeing what failed for this host takes a lock, so only where it matters.
        if best.is_some_and(|(rank, _)| rank <= exit.rank_at_best(whom, now)) {
            continue;
        }
        let rank = exit.rank(host, whom, now);
        if best.is_none_or(|(lowest, _)| rank < lowest) {
            best = Some((rank, exit));
        }
        if rank == Rank::default() {
            // Idle and without failures.
            break;
        }
    }
    best.map(|(_, exit)| exit)
}

/// The exits to try, the best first. The first one nearly always works, so the
/// next ones are only looked for once it didn't.
pub(super) struct Candidates<'a> {
    hub: &'a Hub,
    wanted: Option<Wanted>,
    host: &'a str,
    whom: For,
    turn: usize,
    /// How many to look for next time.
    batch: usize,
    tried: HashSet<ExitId>,
    ready: std::vec::IntoIter<ExitSnap>,
}

impl<'a> Candidates<'a> {
    pub fn new(hub: &'a Hub, from: Through, host: &'a str, whom: For) -> Self {
        let (wanted, ready) = match from {
            Through::Best(wanted) => (Some(wanted), Vec::new()),
            Through::This(exit) => (None, vec![exit]),
        };
        Candidates {
            hub,
            turn: match wanted {
                Some(_) => hub.rr.fetch_add(1, Ordering::Relaxed),
                None => 0,
            },
            wanted,
            host,
            whom,
            batch: 1,
            tried: HashSet::new(),
            ready: ready.into_iter(),
        }
    }

    pub async fn next(&mut self) -> Option<ExitSnap> {
        if let Some(exit) = self.ready.next() {
            return Some(exit);
        }
        let more = self
            .hub
            .live(self.wanted.as_ref()?, |exits| self.find(exits));
        let more = more.await;
        self.tried.extend(more.iter().map(|exit| exit.id.clone()));
        self.batch = self.batch.saturating_mul(16);
        self.ready = more.into_iter();
        self.ready.next()
    }

    fn find(&self, mut exits: Vec<Live>) -> Vec<ExitSnap> {
        if exits.is_empty() {
            return Vec::new();
        }
        // Everyone gets a turn among equals.
        let start = self.turn % exits.len();
        let now = unix_now();
        if self.batch == 1 {
            let in_turn = exits[start..].iter().chain(&exits[..start]);
            let best = best(in_turn, self.host, self.whom, now);
            return best.map(Live::snap).into_iter().collect();
        }
        exits.rotate_left(start);
        exits.retain(|exit| !self.tried.contains(&exit.id()));
        exits.sort_by_cached_key(|exit| exit.rank(self.host, self.whom, now));
        exits.iter().take(self.batch).map(Live::snap).collect()
    }
}

/// Where a connection may leave: through one exit, or the best of several.
pub(super) enum Through {
    This(ExitSnap),
    Best(Wanted),
}

impl Hub {
    /// Look at the exits that are wanted, in place: `look` holds up everyone else
    /// who needs the external proxies, so it can't wait for anything.
    pub(super) async fn live<T>(&self, wanted: &Wanted, look: impl FnOnce(Vec<Live>) -> T) -> T {
        let nodes = self.nodes.lock().await.clone();
        let external = self.upstreams.lock().await;
        let mut exits = Vec::with_capacity(nodes.len() + external.len());
        let devices = nodes.iter().filter(|node| wanted.device(node));
        exits.extend(devices.map(|node| Live::Device(node)));
        let external = external.values().filter(|it| wanted.external(it));
        exits.extend(external.map(|runtime| Live::External(runtime)));
        if let Which::Again(name) = &wanted.which {
            if exits.iter().any(|exit| exit.is_called(name)) {
                exits.retain(|exit| exit.is_called(name));
            }
        }
        look(exits)
    }

    /// The exits a client's route allows, and the session it named.
    ///
    /// Source-of-truth open-relay guard: external proxies are never allowed when
    /// proxy authentication is off, including explicit `+name` pins.
    pub(super) async fn wanted(
        &self,
        route: Route,
        allow_upstreams: bool,
    ) -> (Wanted, Option<String>) {
        let mut session = None;
        let (devices, external) = match route {
            Route::ExitType(external) => (!external, external),
            _ => (true, true),
        };
        let which = match route {
            Route::Pool | Route::ExitType(_) => Which::Any,
            Route::Device(name) => Which::Named(name),
            Route::Region(country) => Which::Region(Country::new(&country)),
            Route::Group(group) => Which::Group(group),
            Route::Session(key) => {
                let before = self.session_node(&key).await;
                session = Some(key);
                before.map_or(Which::Any, Which::Again)
            }
        };
        let wanted = Wanted {
            devices,
            external: external && allow_upstreams,
            ..Wanted::all(which)
        };
        (wanted, session)
    }

    /// Everything a route allows, for the dashboard's test of a route.
    pub(super) async fn route_exits(&self, route: Route) -> (Vec<ExitSnap>, Option<String>) {
        let allow_upstreams = self.store.auth_required().unwrap_or(false);
        let (wanted, session) = self.wanted(route, allow_upstreams).await;
        let exits = self.live(&wanted, |exits| exits.iter().map(Live::snap).collect());
        (exits.await, session)
    }

    /// The device to carry UDP: a healthy one if there is one, with the fewest
    /// connections.
    pub(super) async fn udp_exit(&self, from: Through) -> Result<ExitSnap, String> {
        const CANNOT: &str = "this exit cannot carry UDP";
        let wanted = match from {
            Through::This(exit) if mesh::carries_udp(&exit) => return Ok(exit),
            Through::This(_) => return Err(CANNOT.into()),
            Through::Best(wanted) => wanted,
        };
        let now = unix_now();
        self.live(&wanted, |exits| {
            if exits.is_empty() {
                return Err(wanted.nobody.clone());
            }
            let able = exits.iter().filter(|exit| match exit {
                Live::Device(node) => node.protocol_version >= super::UDP_MIN_VERSION,
                Live::External(_) => false,
            });
            able.min_by_key(|exit| (exit.fails(now) >= UNHEALTHY_AT, exit.health().3.total()))
                .map(Live::snap)
                .ok_or_else(|| CANNOT.into())
        })
        .await
    }
}

/// Everything of one kind, as copies, for tests.
#[cfg(test)]
impl Hub {
    async fn every(&self, which: Which) -> Vec<ExitSnap> {
        self.live(&Wanted::all(which), |exits| {
            exits.iter().map(Live::snap).collect()
        })
        .await
    }

    pub(super) async fn snapshot(&self) -> Vec<ExitSnap> {
        self.every(Which::Any).await
    }

    pub(super) async fn snapshot_named(&self, name: &str) -> Vec<ExitSnap> {
        self.every(Which::Named(name.into())).await
    }

    pub(super) async fn snapshot_region(&self, country: &str) -> Vec<ExitSnap> {
        self.every(Which::Region(Country::new(country))).await
    }

    pub(super) async fn snapshot_group(&self, group: &str) -> Vec<ExitSnap> {
        self.every(Which::Group(group.into())).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};
    use tokio::sync::mpsc;
    use warren_proto::HubToNode;

    use super::super::tests::{add_test_upstream, entry, test_hub};
    use super::super::{upstream_routing_status, ProbeOk};
    use super::*;
    use crate::store::{Store, StoredUpstream, UpstreamUpdate};
    use crate::upstream::{parse_line, Scheme};

    const HOST: &str = "example.com";

    /// The same choice in the plain way: copy all exits, keep those that are
    /// allowed, sort them. How it was done before there could be thousands.
    struct Plainly<'a>(&'a Hub);

    impl Plainly<'_> {
        async fn all(&self, named: Option<&str>) -> Vec<ExitSnap> {
            let mut exits: Vec<ExitSnap> = (self.0.nodes.lock().await.iter())
                .filter(|node| node.share.load(Ordering::Relaxed))
                .map(|node| node.snap())
                .collect();
            for runtime in self.0.upstreams.lock().await.values() {
                let stored = runtime.stored.lock().unwrap().clone();
                let status = upstream_routing_status(runtime);
                let works = matches!(status.as_str(), "healthy" | "degraded");
                if stored.enabled && (works || named.is_some()) {
                    exits.push(upstream_snap(runtime, stored, None));
                }
            }
            if let Some(name) = named {
                exits.retain(|exit| exit.name.eq_ignore_ascii_case(name));
            }
            exits
        }

        async fn allowed(&self, route: &Route, external: bool) -> Vec<ExitSnap> {
            let is = |value: &Option<String>, wanted: &str| {
                value
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case(wanted))
            };
            let mut exits = match route {
                Route::Device(name) => self.all(Some(name)).await,
                _ => self.all(None).await,
            };
            if !external {
                exits.retain(|exit| matches!(exit.id, ExitId::Node(_)));
            }
            match route {
                Route::Pool | Route::Device(_) => {}
                Route::Region(country) => exits.retain(|exit| is(&exit.country, country)),
                Route::Group(group) => exits.retain(|exit| is(&exit.group, group)),
                Route::ExitType(external) => {
                    exits.retain(|e| matches!(e.id, ExitId::Upstream(_)) == *external);
                }
                Route::Session(key) => {
                    let sticky = self.0.session_node(key).await.unwrap_or_default();
                    if exits.iter().any(|e| e.name.eq_ignore_ascii_case(&sticky)) {
                        exits.retain(|e| e.name.eq_ignore_ascii_case(&sticky));
                    }
                }
            }
            exits
        }

        fn in_order(&self, mut exits: Vec<ExitSnap>) -> Vec<ExitId> {
            self.0.rank_exits(&mut exits, HOST);
            exits.into_iter().map(|exit| exit.id).collect()
        }

        fn udp(&self, exits: &[ExitSnap]) -> Option<ExitId> {
            let able: Vec<_> = exits.iter().filter(|e| mesh::carries_udp(e)).collect();
            let load = |e: &&&ExitSnap| e.load.total();
            let healthy = |e: &&&ExitSnap| {
                let (fails, last) = (&e.fails, &e.last_fail);
                let (fails, last) = (fails.load(Ordering::Relaxed), last.load(Ordering::Relaxed));
                effective_fails(fails, last, unix_now()) < UNHEALTHY_AT
            };
            let exit = able.iter().filter(healthy).min_by_key(load);
            Some(exit.or_else(|| able.iter().min_by_key(load))?.id.clone())
        }
    }

    async fn drained(mut exits: Candidates<'_>) -> Vec<ExitId> {
        let mut order = Vec::new();
        while let Some(exit) = exits.next().await {
            order.push(exit.id);
            assert!(order.len() < 10_000, "it goes round in circles");
        }
        order
    }

    fn hub() -> Arc<Hub> {
        test_hub(
            Arc::new(Store::open(":memory:").unwrap()),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        )
    }

    /// Names, countries and groups that differ only in case mean the same.
    fn spelled(rng: &mut StdRng, name: String) -> String {
        match rng.gen_range(0..3) {
            0 => name.to_uppercase(),
            _ => name,
        }
    }

    fn unwell(
        rng: &mut StdRng,
        health: (
            &AtomicU32,
            &AtomicI64,
            &StdMutex<HashMap<String, u32>>,
            &Load,
        ),
    ) {
        let (fails, last_fail, host_fails, load) = health;
        fails.store(*[0, 0, 0, 1, 3, 5].choose(rng).unwrap(), Ordering::Relaxed);
        // Old failures don't count.
        let ago = *[0, 0, 1000].choose(rng).unwrap();
        last_fail.store(unix_now() - ago, Ordering::Relaxed);
        let here = *[0, 0, 0, 1, 3].choose(rng).unwrap();
        host_fails.lock().unwrap().insert(HOST.into(), here);
        let clients = *[0, 0, 1, 2, 64].choose(rng).unwrap();
        load.clients.store(clients, Ordering::Relaxed);
        let devices = *[0, 0, 0, 3, 1500].choose(rng).unwrap();
        load.devices.store(devices, Ordering::Relaxed);
    }

    /// `n` devices and external proxies in every state there is, all idle and
    /// well if `calm`.
    async fn random_pool(rng: &mut StdRng, n: usize, calm: bool) -> Arc<Hub> {
        let hub = hub();
        for i in 0..n {
            let country = Some(format!("Country{}", rng.gen_range(0..3)));
            let country = country.map(|name| spelled(rng, name));
            let group = rng.gen_range(0..6);
            let group = (group < 3).then(|| spelled(rng, format!("group{group}")));
            // Few names, so that some are used twice.
            let name = format!("exit{}", rng.gen_range(0..n));
            let name = spelled(rng, name);
            if rng.gen() {
                let mut node = entry(&format!("device{i}"), i as u64);
                node.name = name;
                node.group = group;
                node.info.lock().unwrap().country = country;
                node.share.store(rng.gen_bool(0.8), Ordering::Relaxed);
                node.protocol_version = *[4, 5, 7].choose(rng).unwrap();
                if !calm {
                    unwell(rng, Live::Device(&node).health());
                }
                hub.add_node(node).await;
                continue;
            }
            let runtime = UpstreamRuntime::new(StoredUpstream {
                id: i as i64,
                name,
                spec: parse_line("127.0.0.1:9", Scheme::Http).unwrap(),
                group,
                enabled: rng.gen_bool(0.8),
                created: 0,
            });
            runtime.exit.lock().unwrap().country = country;
            if runtime.stored.lock().unwrap().enabled {
                let status = ["pending", "healthy", "healthy", "degraded", "down"];
                *runtime.status.lock().unwrap() = status.choose(rng).unwrap().to_string();
            }
            if !calm {
                unwell(rng, Live::External(&runtime).health());
            }
            let mut upstreams = hub.upstreams.lock().await;
            upstreams.insert(i as i64, Arc::new(runtime));
        }
        hub
    }

    async fn compare(hub: &Hub, route: Route, turn: usize) {
        let plainly = Plainly(hub);
        for external in [true, false] {
            let exits = plainly.allowed(&route, external).await;
            hub.rr.store(turn, Ordering::Relaxed);
            let expected = plainly.in_order(exits.clone());
            hub.rr.store(turn, Ordering::Relaxed);
            let (wanted, _) = hub.wanted(route.clone(), external).await;
            let from = Through::Best(wanted.clone());
            let order = drained(Candidates::new(hub, from, HOST, For::Client)).await;
            assert_eq!(order, expected, "{route:?}, external {external}");

            let udp = hub.udp_exit(Through::Best(wanted)).await;
            assert_eq!(udp.ok().map(|exit| exit.id), plainly.udp(&exits));
        }
    }

    #[tokio::test]
    async fn exits_are_tried_in_the_order_of_their_rank() {
        for seed in 0..400 {
            let mut rng = StdRng::seed_from_u64(seed);
            // The large ones take several rounds to look through.
            let n = match seed {
                0..=4 => 600,
                _ => rng.gen_range(0..12),
            };
            let hub = random_pool(&mut rng, n, seed % 4 == 0).await;
            let turn = rng.gen_range(0..1000);
            let name = |rng: &mut StdRng| {
                let name = format!("exit{}", rng.gen_range(0..n + 1));
                spelled(rng, name)
            };
            hub.set_session("known", &name(&mut rng)).await;
            for route in [
                Route::Pool,
                Route::Device(name(&mut rng)),
                Route::Device(name(&mut rng)),
                Route::Region("country1".into()),
                Route::Region("nowhere".into()),
                Route::Group("Group1".into()),
                Route::Group("nobody".into()),
                Route::Session("known".into()),
                Route::Session("new".into()),
                Route::ExitType(true),
                Route::ExitType(false),
            ] {
                compare(&hub, route, turn).await;
            }
        }
    }

    #[tokio::test]
    async fn a_device_never_goes_out_through_itself() {
        for seed in 0..50 {
            let mut rng = StdRng::seed_from_u64(seed);
            let hub = random_pool(&mut rng, 8, false).await;
            let itself = NodeId("device3".into());
            let mut exits = Plainly(&hub).allowed(&Route::Pool, true).await;
            exits.retain(|exit| exit.id != ExitId::Node(itself.clone()));
            hub.rr.store(seed as usize, Ordering::Relaxed);
            let expected = Plainly(&hub).in_order(exits);
            hub.rr.store(seed as usize, Ordering::Relaxed);
            let wanted = Wanted {
                not: Some(itself),
                ..Wanted::all(Which::Any)
            };
            let exits = Candidates::new(&hub, Through::Best(wanted), HOST, For::Client);
            assert_eq!(drained(exits).await, expected);
        }
    }

    /// Every device is asked, answers that it can't, and that changes its rank.
    #[tokio::test]
    async fn a_failed_dial_goes_on_with_the_next_best() {
        for seed in 0..20 {
            let mut rng = StdRng::seed_from_u64(seed);
            let hub = hub();
            let (asked, mut order) = mpsc::unbounded_channel();
            for i in 0..rng.gen_range(1..40) {
                let mut node = entry(&format!("device{i}"), i);
                unwell(&mut rng, Live::Device(&node).health());
                let (tx, mut rx) = mpsc::unbounded_channel();
                node.tx = tx.clone();
                let (id, hub, asked) = (node.id.clone(), hub.clone(), asked.clone());
                hub.clone().add_node(node).await;
                tokio::spawn(async move {
                    while let Some(HubToNode::Dial { conn_id, .. }) = rx.recv().await {
                        asked.send(ExitId::Node(id.clone())).unwrap();
                        hub.dial_failed(&tx, conn_id, "no route".into()).await;
                    }
                });
            }
            let mut exits = Plainly(&hub).allowed(&Route::Pool, true).await;
            hub.rr.store(seed as usize, Ordering::Relaxed);
            hub.rank_exits(&mut exits, HOST);
            // Full ones are passed over.
            exits.retain(|exit| exit.slot(For::Client).is_some());
            hub.rr.store(seed as usize, Ordering::Relaxed);
            let from = Through::Best(Wanted::all(Which::Any));
            let failed = hub.connect_via(from, HOST, 443, For::Client).await;
            let reason = failed.err().unwrap();
            assert_eq!(reason == "no route", !exits.is_empty(), "{reason}");
            let mut tried = Vec::new();
            while let Ok(id) = order.try_recv() {
                tried.push(id);
            }
            let expected: Vec<_> = exits.into_iter().map(|exit| exit.id).collect();
            assert_eq!(tried, expected);
        }
    }

    #[tokio::test]
    async fn clients_use_a_busy_exit_when_no_other_has_room() {
        let store = Arc::new(Store::open(":memory:").unwrap());
        let hub = test_hub(
            store,
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let limit = super::super::MAX_FOR_CLIENTS;
        // Clients and devices that use it, and how often it failed.
        for (i, (name, clients, devices, fails)) in [
            ("broken", 0, 0, UNHEALTHY_AT),
            ("busier", limit + 9, 0, 0),
            ("busy", limit, 0, 0),
            ("room", limit - 1, 500, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let node = entry(name, i as u64);
            node.load.clients.store(clients, Ordering::Relaxed);
            node.load.devices.store(devices, Ordering::Relaxed);
            node.fails.store(fails, Ordering::Relaxed);
            node.last_fail.store(unix_now(), Ordering::Relaxed);
            hub.add_node(node).await;
        }
        for (whom, expected) in [
            (For::Client, ["room", "busy", "busier", "broken"]),
            // Devices have places of their own.
            (For::Device, ["busy", "busier", "room", "broken"]),
        ] {
            let from = Through::Best(Wanted::all(Which::Any));
            let mut exits = Candidates::new(&hub, from, HOST, whom);
            for name in expected {
                let id = ExitId::Node(NodeId(name.into()));
                assert!(exits.next().await.unwrap().id == id, "{name}");
            }
        }
    }

    #[tokio::test]
    async fn the_next_request_knows_what_changed() {
        let store = Arc::new(Store::open(":memory:").unwrap());
        store.add_user("u", "p").unwrap();
        let hub = test_hub(
            store.clone(),
            Arc::new(|_| Box::pin(async { Err("unused".into()) })),
        );
        let now = async || {
            let mut names: Vec<_> = hub.snapshot().await.into_iter().map(|e| e.name).collect();
            names.sort();
            // And each is chosen when it is its turn.
            for turn in 0..names.len() {
                hub.rr.store(turn, Ordering::Relaxed);
                let from = Through::Best(Wanted::all(Which::Any));
                let exit = Candidates::new(&hub, from, HOST, For::Client)
                    .next()
                    .await
                    .unwrap();
                assert!(names.contains(&exit.name));
            }
            names.join(" ")
        };
        let device = |name: &str, seq| {
            let mut node = entry(name, seq);
            node.name = name.into();
            node
        };
        assert_eq!(now().await, "");
        hub.add_node(device("phone", 1)).await;
        let laptop = device("laptop", 2);
        let shares = laptop.share.clone();
        hub.add_node(laptop).await;
        assert_eq!(now().await, "laptop phone");
        shares.store(false, Ordering::Relaxed);
        assert_eq!(now().await, "phone");
        shares.store(true, Ordering::Relaxed);
        hub.remove_node(&NodeId("phone".into()), 1).await;
        assert_eq!(now().await, "laptop");

        let id = add_test_upstream(&store, "proxy", 9);
        hub.reload_upstreams().await.unwrap();
        let switch = |enabled| {
            let change = UpstreamUpdate {
                enabled: Some(enabled),
                ..Default::default()
            };
            assert!(store.update_upstream(id, change).unwrap());
        };
        assert_eq!(now().await, "laptop", "not checked yet");
        hub.record_probe(id, Ok(ProbeOk::default())).await;
        assert_eq!(now().await, "laptop proxy");
        for _ in 0..UNHEALTHY_AT {
            assert_eq!(now().await, "laptop proxy");
            hub.record_probe(id, Err("refused".into())).await;
        }
        assert_eq!(now().await, "laptop", "checks fail");
        hub.record_probe(id, Ok(ProbeOk::default())).await;
        assert_eq!(now().await, "laptop proxy");
        switch(false);
        hub.reload_upstreams().await.unwrap();
        assert_eq!(now().await, "laptop", "switched off");
        switch(true);
        hub.reload_upstreams().await.unwrap();
        hub.record_probe(id, Ok(ProbeOk::default())).await;
        assert_eq!(now().await, "laptop proxy");
        store.delete_upstream(id).unwrap();
        hub.reload_upstreams().await.unwrap();
        assert_eq!(now().await, "laptop", "removed");
    }
}
