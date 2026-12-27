//! Connections this process makes to the real network: to the hub, and to the
//! targets other devices ask it to dial.
//!
//! When this computer's own traffic goes through another device (`warren use`),
//! the default route points into warren itself. These connections must not follow
//! it, or the link to the hub would be carried by the link to the hub. So where
//! there can be an interface, a [`Bypass`] pins them to the physical network,
//! from the first one on: a connection can't be moved off a route later.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::RwLock;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::dns;

/// How to reach the physical network whatever the default route says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bypass {
    /// An exit is in use, so the system's own name lookups go through it. Ask
    /// the physical network's resolvers ourselves instead.
    pub exit: bool,
    /// Interface holding the real default route. Unused on Linux, where a
    /// firewall mark and a routing rule do the job and follow network changes.
    pub interface: Option<u32>,
}

/// Mark on packets that skip the tunnel (Linux). Any value works as long as
/// nothing else on the machine uses it.
pub const FWMARK: u32 = 0x7761; // "wa"

static BYPASS: RwLock<Option<Bypass>> = RwLock::new(None);

pub fn set_bypass(bypass: Option<Bypass>) {
    *BYPASS.write().unwrap() = bypass;
}

fn bypass() -> Option<Bypass> {
    BYPASS.read().unwrap().clone()
}

/// Finds the resolvers the physical network came with. Asked every time, since a
/// laptop changes networks.
pub type FindResolvers = fn() -> Vec<IpAddr>;

static RESOLVERS: RwLock<Option<FindResolvers>> = RwLock::new(None);

pub fn set_resolvers(find: Option<FindResolvers>) {
    *RESOLVERS.write().unwrap() = find;
}

/// Resolvers to ask over the physical network, best first.
pub fn resolvers() -> Vec<IpAddr> {
    let find = *RESOLVERS.read().unwrap();
    let mut resolvers = find.map(|find| find()).unwrap_or_default();
    // Never ourselves, and something in case the network named none.
    resolvers.retain(|ip| *ip != IpAddr::V4(crate::peers::RESOLVER));
    if resolvers.is_empty() {
        resolvers.push(Ipv4Addr::new(1, 1, 1, 1).into());
    }
    resolvers
}

/// What this device lets others do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Others may use this device's internet connection.
    pub share: bool,
    /// Others may not reach this device or anything on its local network.
    pub shields_up: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            share: true,
            shields_up: false,
        }
    }
}

impl Policy {
    /// Check an address another device asked for, after name lookup, so a public
    /// name that points somewhere private is judged by where it points.
    pub fn check(&self, ip: IpAddr) -> Result<(), &'static str> {
        let ip = ip.to_canonical();
        let own = ip.is_loopback() || ip.is_unspecified();
        if self.shields_up && (own || is_local(ip) || is_mine(ip)) {
            return Err("this device doesn't accept connections (shields up)");
        }
        // Devices are reached through the hub. An exit that dialed one here would
        // do so as itself, with its own rights.
        if matches!(ip, IpAddr::V4(ip) if crate::peers::ip_addr(ip).is_some()) {
            return Err("that is a device's address; connect to it directly");
        }
        if !self.share && !own {
            return Err("this device doesn't share its internet connection");
        }
        Ok(())
    }
}

/// Is this one of this computer's own addresses? Then that is also the address
/// it would talk to it from.
fn is_mine(ip: IpAddr) -> bool {
    let any: IpAddr = if ip.is_ipv6() {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    // Connecting a UDP socket sends nothing.
    let from = std::net::UdpSocket::bind((any, 0)).and_then(|socket| {
        socket.connect((ip, 9))?;
        socket.local_addr()
    });
    from.is_ok_and(|from| from.ip() == ip)
}

/// Wait until the connection from `local` to `remote` is dead and can't know it,
/// and say why. Either this computer slept through `silence`, after which the other
/// side has given up on it, or it moved to another network. The connection itself
/// would take half a minute or more to notice.
pub async fn lost(local: SocketAddr, remote: SocketAddr, silence: Duration) -> &'static str {
    let mut slept = time_asleep();
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if slept_through(silence, &mut slept, time_asleep()) {
            return "this computer was asleep";
        }
        if has_moved(local, remote).await {
            return "this computer moved to another network";
        }
    }
}

/// Is the address of this end gone, while there is a way to `remote` from another?
async fn has_moved(local: SocketAddr, remote: SocketAddr) -> bool {
    let mut own = local;
    own.set_port(0);
    let bound = std::net::UdpSocket::bind(own);
    is_gone(bound.err().map(|e| e.kind())) && way(remote).await.is_some()
}

/// Does this answer to using an address say that this computer doesn't have it?
/// It can also fail with too many files open, and then the link is still fine.
fn is_gone(error: Option<io::ErrorKind>) -> bool {
    error == Some(io::ErrorKind::AddrNotAvailable)
}

/// Wait until this computer gets a way to `remote`, or another one than it has
/// now, looking `every` so often. Asking the system for the way sends nothing.
pub async fn new_way(remote: Option<SocketAddr>, every: Duration) {
    // Without a hub that ever answered, any address out there will do.
    let remote = remote.unwrap_or(SocketAddr::from(([1, 1, 1, 1], 443)));
    let mut known = way(remote).await;
    loop {
        tokio::time::sleep(every).await;
        if is_new(&mut known, way(remote).await) {
            return;
        }
    }
}

/// Is there a way `now`, and another than there was? One that was gone for a
/// while is new too.
fn is_new(known: &mut Option<IpAddr>, now: Option<IpAddr>) -> bool {
    std::mem::replace(known, now) != now && now.is_some()
}

/// The address this computer would use to talk to `remote`, if it could now.
async fn way(remote: SocketAddr) -> Option<IpAddr> {
    let socket = udp(remote.ip()).await.ok()?;
    socket.connect(remote).await.ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

/// Did this computer sleep for `silence` or longer at a stretch, given the time it
/// had slept `before` and has slept `now`? Several short naps don't count: the other
/// side heard from us in between.
fn slept_through(silence: Duration, before: &mut Duration, now: Duration) -> bool {
    now.saturating_sub(std::mem::replace(before, now)) >= silence
}

/// How long this computer has been asleep since it started. The clock behind every
/// timer here stands still meanwhile, so none of them notices. On Windows that
/// clock goes on, so there is nothing to find out there.
fn time_asleep() -> Duration {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return clock(libc::CLOCK_BOOTTIME).saturating_sub(clock(libc::CLOCK_MONOTONIC));
    #[cfg(target_os = "macos")]
    // The plain one follows the date there, and setting that is no sleep.
    return clock(libc::CLOCK_MONOTONIC_RAW).saturating_sub(clock(libc::CLOCK_UPTIME_RAW));
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    Duration::ZERO
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn clock(id: libc::clockid_t) -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the pointer is to a timespec of ours.
    if unsafe { libc::clock_gettime(id, &mut time) } != 0 {
        return Duration::ZERO;
    }
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// Addresses that mean something only on the network this computer is on.
pub fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                // Carrier-grade NAT, also Tailscale.
                || (a == 100 && (64..128).contains(&b))
                // warren's own device addresses.
                || crate::peers::ip_addr(ip).is_some()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (ip.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (ip.segments()[0] & 0xffc0) == 0xfe80 // link local
        }
    }
}

/// Look up a name on the real network.
pub async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Known without asking. IPv4 first: more servers listen there.
    if host.eq_ignore_ascii_case("localhost") {
        let loopback: [IpAddr; 2] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
        return Ok(loopback.map(|ip| SocketAddr::new(ip, port)).to_vec());
    }
    let addrs: Vec<SocketAddr> = if bypass().is_some_and(|b| b.exit) {
        let ips = match in_hosts_file(host) {
            Some(ip) => vec![ip],
            None => dns::lookup(host, &resolvers()).await?,
        };
        ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()
    } else {
        tokio::net::lookup_host((host, port)).await?.collect()
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host} has no address"),
        ));
    }
    Ok(addrs)
}

/// What the hosts file says about a name, which DNS doesn't know.
fn in_hosts_file(host: &str) -> Option<IpAddr> {
    let path = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{root}\System32\drivers\etc\hosts")
    } else {
        "/etc/hosts".into()
    };
    find_host(&std::fs::read_to_string(path).ok()?, host)
}

fn find_host(hosts: &str, host: &str) -> Option<IpAddr> {
    hosts.lines().find_map(|line| {
        let mut words = line.split('#').next()?.split_whitespace();
        let ip = words.next()?.parse().ok()?;
        words
            .any(|name| name.eq_ignore_ascii_case(host))
            .then_some(ip)
    })
}

/// How long an address may stay silent before the next one is tried too. Longer
/// than nearly every connection takes, so most servers never see a second.
const PATIENCE: Duration = Duration::from_millis(300);

/// Connect on the real network, to the first of its addresses that answers.
pub async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    connect_any(&resolve(host, port).await?).await
}

/// Connect for another device: only to addresses the policy allows.
pub async fn connect_for(host: &str, port: u16, policy: Policy) -> io::Result<TcpStream> {
    connect_any(&allowed(resolve(host, port).await?, policy)?).await
}

/// Those of the addresses that the policy allows, or why it allows none.
fn allowed(mut addrs: Vec<SocketAddr>, policy: Policy) -> io::Result<Vec<SocketAddr>> {
    let mut refused = None;
    addrs.retain(|addr| match policy.check(addr.ip()) {
        Ok(()) => true,
        Err(why) => {
            refused = Some(why);
            false
        }
    });
    match refused {
        Some(why) if addrs.is_empty() => Err(io::Error::new(io::ErrorKind::PermissionDenied, why)),
        _ => Ok(addrs),
    }
}

/// Connect on the real network to one of these.
pub async fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    first_to_answer(addrs, connect_addr).await
}

/// Connect to whichever address answers first. The next one is tried once the one
/// before failed, or has said nothing for [`PATIENCE`]: a name can lead to IPv6
/// where that goes nowhere, or to a server that is gone, and nobody waits that out.
async fn first_to_answer<T, F>(
    addrs: &[SocketAddr],
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
    let mut untried = both_kinds(addrs).into_iter();
    let mut tries = FuturesUnordered::new();
    loop {
        match untried.next() {
            Some(addr) => tries.push(connect(addr)),
            None if tries.is_empty() => return Err(last),
            None => {}
        }
        let ended = tokio::select! {
            ended = tries.next() => ended,
            () = tokio::time::sleep(PATIENCE), if untried.len() > 0 => None,
        };
        match ended {
            // The others are dropped, which ends them.
            Some(Ok(stream)) => return Ok(stream),
            // "Refused" says more than that there is no IPv6 here.
            Some(Err(_)) if last.kind() == io::ErrorKind::ConnectionRefused => {}
            Some(Err(error)) => last = error,
            None => {}
        }
    }
}

/// The addresses with IPv4 and IPv6 taking turns, so that a name with many of the
/// kind that doesn't work here gets to the other one soon. The first stays first.
fn both_kinds(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let first = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let mut one = addrs.iter().filter(|addr| addr.is_ipv6() == first);
    let mut other = addrs.iter().filter(|addr| addr.is_ipv6() != first);
    let turns = std::iter::from_fn(|| Some([one.next(), other.next()]));
    let turns = turns.take_while(|turn| turn.iter().any(Option::is_some));
    turns.flatten().flatten().copied().collect()
}

async fn connect_addr(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(bypass) = bypass().filter(|_| !addr.ip().is_loopback()) {
        pin(&socket, &bypass, addr.is_ipv6())?;
    }
    let stream = socket.connect(addr).await?;
    let _ = stream.set_nodelay(true); // proxied bytes: no Nagle stalls
    Ok(stream)
}

/// A UDP socket to reach addresses like this one: this computer's own if it is
/// loopback, else any on the real network.
pub async fn udp(to: IpAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = if to.is_ipv6() {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    // Pinned to a network interface, a socket can't reach loopback.
    if let Some(bypass) = bypass().filter(|_| !to.is_loopback()) {
        pin(&socket, &bypass, to.is_ipv6())?;
    }
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn pin<S: std::os::fd::AsFd>(socket: &S, _: &Bypass, _: bool) -> io::Result<()> {
    socket2::SockRef::from(socket).set_mark(FWMARK)
}

#[cfg(target_os = "macos")]
fn pin<S: std::os::fd::AsFd>(socket: &S, bypass: &Bypass, ipv6: bool) -> io::Result<()> {
    let index = bypass.interface.and_then(std::num::NonZeroU32::new);
    let socket = socket2::SockRef::from(socket);
    if ipv6 {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}

#[cfg(windows)]
fn pin<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    bypass: &Bypass,
    ipv6: bool,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
    };
    let Some(index) = bypass.interface else {
        return Ok(());
    };
    // The IPv4 option wants the index in network byte order, the IPv6 one does not.
    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    // SAFETY: the socket is open for the duration of the borrow, and the pointer
    // and length describe `value`.
    let failed = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&raw const value).cast(),
            size_of_val(&value) as i32,
        )
    };
    if failed != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn pin<S>(_: &S, _: &Bypass, _: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(share: bool, shields_up: bool, ip: &str) -> bool {
        Policy { share, shields_up }
            .check(ip.parse().unwrap())
            .is_ok()
    }

    #[test]
    fn default_policy_allows_everything() {
        for ip in ["1.1.1.1", "127.0.0.1", "192.168.1.1", "::1"] {
            assert!(allowed(true, false, ip), "{ip}");
        }
        // Except other devices, which the exit would reach as itself.
        assert!(!allowed(true, false, "198.19.0.2"));
        assert!(!allowed(true, false, "::ffff:198.19.0.2"));
    }

    #[test]
    fn not_sharing_leaves_only_the_device_itself() {
        assert!(allowed(false, false, "127.0.0.1"));
        assert!(allowed(false, false, "::1"));
        assert!(!allowed(false, false, "1.1.1.1"));
        assert!(!allowed(false, false, "192.168.1.1"));
    }

    #[test]
    fn shields_up_leaves_only_the_internet() {
        assert!(allowed(true, true, "1.1.1.1"));
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "169.254.1.1",
            "100.100.1.1",
            "198.19.0.2",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!allowed(true, true, ip), "{ip}");
        }
        assert!(!allowed(false, true, "1.1.1.1"));
    }

    #[test]
    fn reads_the_hosts_file() {
        let hosts = "127.0.0.1 localhost\n# 1.1.1.1 no\n10.0.0.5\thub.lan Hub # mine\nbad line\n";
        assert_eq!(find_host(hosts, "hub"), Some([10, 0, 0, 5].into()));
        assert_eq!(find_host(hosts, "HUB.LAN"), Some([10, 0, 0, 5].into()));
        assert_eq!(find_host(hosts, "no"), None);
        assert_eq!(find_host(hosts, "mine"), None);
    }

    /// Which addresses are tried, after how many milliseconds, until one connects.
    /// An address's port says what it does: 1 nothing, 2 refuses, 3 has no way
    /// there, more answers after so many milliseconds.
    async fn tried(addrs: &[&str]) -> (Vec<(String, u128)>, io::Result<SocketAddr>) {
        let addrs: Vec<SocketAddr> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        let start = tokio::time::Instant::now();
        let tried = std::sync::Mutex::new(Vec::new());
        let connect = |addr: SocketAddr| {
            let at = start.elapsed().as_millis();
            tried.lock().unwrap().push((addr.ip().to_string(), at));
            async move {
                match addr.port() {
                    1 => std::future::pending().await,
                    2 => return Err(io::ErrorKind::ConnectionRefused.into()),
                    3 => return Err(io::ErrorKind::NetworkUnreachable.into()),
                    ms => tokio::time::sleep(Duration::from_millis(ms.into())).await,
                }
                Ok(addr)
            }
        };
        let limit = Duration::from_secs(10);
        let result = tokio::time::timeout(limit, first_to_answer(&addrs, connect)).await;
        let result = result.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        (tried.into_inner().unwrap(), result)
    }

    fn at(tries: &[(&str, u128)]) -> Vec<(String, u128)> {
        tries.iter().map(|(ip, ms)| (ip.to_string(), *ms)).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_prompt_server_is_asked_once() {
        let (tries, result) = tried(&["[2001:db8::1]:250", "192.0.2.1:20", "192.0.2.2:20"]).await;
        assert_eq!(tries, at(&[("2001:db8::1", 0)]));
        assert!(result.unwrap().is_ipv6());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_does_not_hold_up_the_next() {
        // Several IPv6 addresses that go nowhere, the usual way for this to happen.
        let dead = ["[2001:db8::1]:1", "[2001:db8::2]:1", "[2001:db8::3]:1"];
        let (tries, result) = tried(&[dead[0], dead[1], dead[2], "192.0.2.1:40"]).await;
        assert_eq!(tries, at(&[("2001:db8::1", 0), ("192.0.2.1", 300)]));
        assert!(result.unwrap().is_ipv4());
        // Slow is not dead: the first may still win.
        let (tries, result) = tried(&["192.0.2.1:400", "192.0.2.2:400"]).await;
        assert_eq!(tries, at(&[("192.0.2.1", 0), ("192.0.2.2", 300)]));
        assert_eq!(result.unwrap().ip().to_string(), "192.0.2.1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_moves_on_at_once_and_the_best_reason_is_kept() {
        let (tries, result) = tried(&["[2001:db8::1]:3", "192.0.2.1:20"]).await;
        assert_eq!(tries, at(&[("2001:db8::1", 0), ("192.0.2.1", 0)]));
        assert!(result.is_ok());
        for refused_last in [
            ["192.0.2.1:3", "192.0.2.2:2"],
            ["192.0.2.1:2", "192.0.2.2:3"],
        ] {
            let (_, result) = tried(&refused_last).await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        }
        let (tries, result) = tried(&[]).await;
        assert!(tries.is_empty() && result.is_err());
    }

    #[test]
    fn only_allowed_addresses_are_left_to_try() {
        let shields = Policy {
            share: true,
            shields_up: true,
        };
        let addrs = |list: &[&str]| list.iter().map(|a| a.parse().unwrap()).collect::<Vec<_>>();
        // A public name can lead to private addresses among others.
        let mixed = [
            "10.0.0.1:80",
            "1.1.1.1:80",
            "[::1]:80",
            "192.168.1.1:80",
            "8.8.8.8:80",
        ];
        let left = super::allowed(addrs(&mixed), shields).unwrap();
        assert_eq!(left, addrs(&["1.1.1.1:80", "8.8.8.8:80"]));
        let error = super::allowed(addrs(&["10.0.0.1:80"]), shields).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_way_is_new_when_it_comes_back_or_changes() {
        let (home, cafe) = (Some([192, 168, 1, 2].into()), Some([10, 0, 0, 7].into()));
        let mut known = home;
        assert!(!is_new(&mut known, home));
        assert!(!is_new(&mut known, None), "no network is no reason to try");
        assert!(!is_new(&mut known, None));
        assert!(is_new(&mut known, home), "the same one, back again");
        assert!(is_new(&mut known, cafe));
        assert!(!is_new(&mut known, cafe));
    }

    #[test]
    fn only_a_long_sleep_counts() {
        let secs = Duration::from_secs;
        let mut slept = secs(1000);
        // Naps of a minute, over and over, and none at all.
        for nap in 1..=10 {
            assert!(!slept_through(secs(75), &mut slept, secs(1000 + nap * 60)));
            assert!(!slept_through(secs(75), &mut slept, secs(1000 + nap * 60)));
        }
        // Ten minutes in one go, which are over then.
        assert!(slept_through(secs(75), &mut slept, secs(2200)));
        assert!(!slept_through(secs(75), &mut slept, secs(2200)));
        // The two clocks are read one after the other.
        assert!(!slept_through(secs(75), &mut slept, secs(2199)));
    }

    /// What the system itself says, on every one this is tested on.
    #[test]
    fn only_a_missing_address_means_that_it_is_gone() {
        let bind = |ip: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            std::net::UdpSocket::bind((ip, 0)).err().map(|e| e.kind())
        };
        assert!(!is_gone(bind("127.0.0.1")));
        assert!(is_gone(bind("198.51.100.1")), "nobody has this one");
        if bind("::1").is_none() {
            assert!(is_gone(bind("2001:db8::1")));
        }
        // Too many open files, in the numbers of Unix and of Windows.
        for number in [24, 10024] {
            assert!(!is_gone(Some(io::Error::from_raw_os_error(number).kind())));
        }
    }

    /// For real, on every system this is tested on: the clock and the sockets are
    /// those of this computer, only the waiting in between is skipped.
    #[tokio::test(start_paused = true)]
    async fn a_link_at_rest_is_not_given_up() {
        let hour = Duration::from_secs(3600);
        for local in ["127.0.0.1:4000", "[::1]:4000"] {
            let local: SocketAddr = local.parse().unwrap();
            if std::net::UdpSocket::bind((local.ip(), 0)).is_err() {
                continue; // no IPv6 here
            }
            let lost = lost(local, local, Duration::from_secs(75));
            assert!(tokio::time::timeout(hour, lost).await.is_err());
            let new = new_way(Some(local), Duration::from_secs(2));
            assert!(tokio::time::timeout(hour, new).await.is_err());
        }
    }

    #[test]
    fn the_clocks_of_this_computer_agree_that_it_is_awake() {
        let start = std::time::Instant::now();
        let (first, mut last) = (time_asleep(), time_asleep());
        while start.elapsed() < Duration::from_millis(200) {
            // Far less than the 75 s that count, and never a step.
            assert!(!slept_through(
                Duration::from_secs(1),
                &mut last,
                time_asleep()
            ));
        }
        assert!(last.saturating_sub(first) < Duration::from_secs(1));
        assert!(first.saturating_sub(last) < Duration::from_secs(1));
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        assert!(
            clock(libc::CLOCK_MONOTONIC) > Duration::ZERO,
            "it can be read"
        );
    }

    #[tokio::test]
    async fn policy_applies_after_name_lookup() {
        let shields = Policy {
            share: true,
            shields_up: true,
        };
        let error = connect_for("localhost", 1, shields).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
