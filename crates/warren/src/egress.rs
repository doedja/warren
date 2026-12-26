//! Connections this process makes to the real network: to the hub, and to the
//! targets other devices ask it to dial.
//!
//! When this computer's own traffic goes through another device (`warren use`),
//! the default route points into warren itself. These connections must not follow
//! it, or the link to the hub would be carried by the link to the hub. So where
//! there can be an interface, a [`Bypass`] pins them to the physical network,
//! from the first one on: a connection can't be moved off a route later.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::RwLock;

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

/// Wait until the connection from `local` to `remote` is dead because this
/// computer moved to another network: its address is gone, and there is a way to
/// `remote` from another. The connection itself would take minutes to notice.
pub async fn moved(local: SocketAddr, remote: SocketAddr) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let mut own = local;
        own.set_port(0);
        if std::net::UdpSocket::bind(own).is_ok() {
            continue;
        }
        if let Ok(socket) = udp(remote.ip()).await {
            if socket.connect(remote).await.is_ok() {
                return;
            }
        }
    }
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
            None => {
                let found = dns::lookup(host, &resolvers()).await?;
                found.into_iter().map(IpAddr::from).collect()
            }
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

/// Connect on the real network, trying each address in turn.
pub async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    connect_any(&resolve(host, port).await?).await
}

/// Connect for another device: only to addresses the policy allows.
pub async fn connect_for(host: &str, port: u16, policy: Policy) -> io::Result<TcpStream> {
    let mut refused = None;
    let mut addrs = resolve(host, port).await?;
    addrs.retain(|addr| match policy.check(addr.ip()) {
        Ok(()) => true,
        Err(why) => {
            refused = Some(why);
            false
        }
    });
    match refused {
        Some(why) if addrs.is_empty() => Err(io::Error::new(io::ErrorKind::PermissionDenied, why)),
        _ => connect_any(&addrs).await,
    }
}

async fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
    for addr in addrs {
        match connect_addr(*addr).await {
            Ok(stream) => return Ok(stream),
            // "Refused" says more than that there is no IPv6 here.
            Err(_) if last.kind() == io::ErrorKind::ConnectionRefused => {}
            Err(error) => last = error,
        }
    }
    Err(last)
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
