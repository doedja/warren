//! Names on the network interface. `home-pc.warren` is a device's address.
//!
//! While traffic goes through an exit, every other name gets a stand-in address
//! too, and the exit is told the name rather than an address. It then resolves
//! to whatever is right *there*, this computer's own resolver never hears of it,
//! and it works with proxies that wouldn't carry DNS.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{timeout, Duration};
use warren_proto::{Exit, DEVICE_DOMAIN};

use crate::dns::{self, NOERROR, NXDOMAIN, SERVFAIL, TYPE_A, TYPE_AAAA};
use crate::egress;
use crate::peers::{device_ref, label, DeviceRef};
use crate::router::Router;

/// 198.18.0.0/16, right below the devices' 198.19.0.0/16. Both belong to a range
/// set aside for benchmarks, so nothing real is there.
const STAND_INS: [u8; 2] = [198, 18];
/// Short, so programs ask again soon after things change.
const TTL: u32 = 30;
/// Asked through the exit for the rare records that aren't addresses.
const PUBLIC_RESOLVER: (&str, u16) = ("1.1.1.1", 53);
const EXIT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Record types that tell a browser about addresses in other ways. Answering
/// "none" makes it use the address it was given.
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;

#[derive(Default)]
pub struct Names {
    stand_ins: Mutex<StandIns>,
}

/// Names by address and back. A ring: after 65,000 names the oldest makes room.
#[derive(Default)]
struct StandIns {
    by_name: HashMap<String, u16>,
    by_index: HashMap<u16, String>,
    next: u16,
}

impl Names {
    /// The address standing in for a name, the same one every time.
    pub fn stand_in(&self, name: &str) -> Ipv4Addr {
        let mut names = self.stand_ins.lock().unwrap();
        let index = match names.by_name.get(name) {
            Some(index) => *index,
            None => {
                // Skip .0.0 so no name gets the network's own address.
                let index = names.next.max(1);
                names.next = index.wrapping_add(1);
                if let Some(old) = names.by_index.insert(index, name.to_string()) {
                    names.by_name.remove(&old);
                }
                names.by_name.insert(name.to_string(), index);
                index
            }
        };
        let [hi, lo] = index.to_be_bytes();
        Ipv4Addr::new(STAND_INS[0], STAND_INS[1], hi, lo)
    }

    /// The name an address stands for. `None`: not a stand-in. `Some(None)`: a
    /// stand-in from before this service started, for who knows what.
    pub fn name_of(&self, ip: Ipv4Addr) -> Option<Option<String>> {
        let [a, b, hi, lo] = ip.octets();
        ([a, b] == STAND_INS).then(|| {
            let names = self.stand_ins.lock().unwrap();
            names.by_index.get(&u16::from_be_bytes([hi, lo])).cloned()
        })
    }

    /// Answer a DNS query sent to the interface's resolver.
    pub async fn answer(&self, router: &Router, query: &[u8]) -> Option<Vec<u8>> {
        let question = dns::question(query)?;
        let reply = |rcode, ips: &[Ipv4Addr]| Some(dns::reply(query, &question, rcode, ips, TTL));
        if let Some(device) = asked_device(&question.name) {
            let Some(network) = router.link.last_peers().await else {
                return reply(SERVFAIL, &[]);
            };
            let ip = match &device {
                DeviceRef::Label(name) if label(&network.me.name) == *name => network.me.ip,
                DeviceRef::Label(name) => network
                    .peers
                    .iter()
                    .find(|p| p.device && label(&p.name) == *name)
                    .and_then(|p| p.ip),
                DeviceRef::Addr(_) => None,
            };
            return match ip {
                Some(ip) if question.qtype == TYPE_A => reply(NOERROR, &[ip]),
                Some(_) => reply(NOERROR, &[]),
                None => reply(NXDOMAIN, &[]),
            };
        }
        if question.name.rsplit('.').next() == Some(DEVICE_DOMAIN) {
            // Ours, and nobody has it: not something to ask others about.
            return reply(NXDOMAIN, &[]);
        }
        let exit = router.exit().filter(|_| !is_local_name(&question.name));
        let answer = match exit {
            None => ask_around(query).await,
            Some(exit) => match question.qtype {
                TYPE_A => return reply(NOERROR, &[self.stand_in(&question.name)]),
                TYPE_AAAA | TYPE_SVCB | TYPE_HTTPS => return reply(NOERROR, &[]),
                _ => ask_through(router, exit, query).await,
            },
        };
        answer.or_else(|| reply(SERVFAIL, &[]))
    }
}

fn asked_device(name: &str) -> Option<DeviceRef> {
    // The bare domain itself has no address.
    device_ref(name).filter(|device| matches!(device, DeviceRef::Label(_)))
}

/// Names that only the local network's own resolver can know.
fn is_local_name(name: &str) -> bool {
    !name.contains('.')
        || [
            ".local",
            ".lan",
            ".home",
            ".internal",
            ".intranet",
            ".localdomain",
            ".home.arpa",
            ".in-addr.arpa",
            ".ip6.arpa",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Ask the resolvers this computer would use without warren.
async fn ask_around(query: &[u8]) -> Option<Vec<u8>> {
    for resolver in egress::resolvers() {
        if let Ok(answer) = dns::exchange(query, SocketAddr::new(resolver, 53)).await {
            return Some(answer);
        }
    }
    None
}

/// Ask a public resolver through the exit. Over TCP, which every exit carries.
async fn ask_through(router: &Router, exit: Exit, query: &[u8]) -> Option<Vec<u8>> {
    let exchange = async {
        let (host, port) = PUBLIC_RESOLVER;
        let mut stream = router.through(host, port, exit).await.ok()?;
        let length = u16::try_from(query.len()).ok()?;
        stream.write_all(&length.to_be_bytes()).await.ok()?;
        stream.write_all(query).await.ok()?;
        stream.flush().await.ok()?;
        let length = stream.read_u16().await.ok()?;
        let mut answer = vec![0; usize::from(length)];
        stream.read_exact(&mut answer).await.ok()?;
        Some(answer)
    };
    timeout(EXIT_LOOKUP_TIMEOUT, exchange).await.ok().flatten()
}

/// Where a DNS-over-TCP connection to the interface's resolver should end up:
/// large answers don't fit the usual packets.
pub fn tcp_resolver(exit: bool) -> Option<SocketAddr> {
    if exit {
        let (host, port) = PUBLIC_RESOLVER;
        return Some(SocketAddr::new(host.parse().ok()?, port));
    }
    Some(SocketAddr::new(*egress::resolvers().first()?, 53))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stand_ins_are_stable_and_reversible() {
        let names = Names::default();
        let one = names.stand_in("example.com");
        let two = names.stand_in("example.org");
        assert_ne!(one, two);
        assert_eq!(names.stand_in("example.com"), one);
        assert_eq!(names.name_of(one), Some(Some("example.com".into())));
        assert_eq!(names.name_of([198, 18, 200, 1].into()), Some(None));
        assert_eq!(names.name_of([198, 19, 0, 2].into()), None);
        assert_eq!(names.name_of([1, 1, 1, 1].into()), None);
    }

    #[test]
    fn stand_ins_wrap_around() {
        let names = Names::default();
        let first = names.stand_in("0.example");
        for n in 1..65535 {
            names.stand_in(&format!("{n}.example"));
        }
        assert_eq!(names.name_of(first), Some(Some("0.example".into())));
        assert_eq!(names.stand_in("new.example"), first);
        assert_eq!(names.name_of(first), Some(Some("new.example".into())));
        assert_ne!(names.stand_in("0.example"), first);
    }

    #[test]
    fn knows_names_only_the_local_network_has() {
        for name in ["printer", "nas.lan", "router.home.arpa", "tv.local"] {
            assert!(is_local_name(name), "{name}");
        }
        for name in ["example.com", "lan.example.com", "homelan"] {
            assert_eq!(is_local_name(name), !name.contains('.'), "{name}");
        }
    }
}
