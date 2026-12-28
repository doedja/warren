//! Who is on the network: device names, addresses, and the list a device gets
//! back when it asks (`warren status`). Shared by the hub, which builds the list,
//! and the device, which reads it.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use warren_proto::{Exit, DEVICE_DOMAIN};

use crate::countries::Country;

/// First two octets of every device address. 198.18.0.0/15 is reserved for
/// benchmarking (RFC 2544), so it is not routed on the internet and rarely used
/// at home. Tailscale's 100.64.0.0/10 is avoided so both can run side by side.
const NET: [u8; 2] = [198, 19];
/// Where each device's own resolver answers.
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(NET[0], NET[1], 0, 1);

/// The device address for a stored host part.
pub fn addr_ip(addr: u16) -> Ipv4Addr {
    let [hi, lo] = addr.to_be_bytes();
    Ipv4Addr::new(NET[0], NET[1], hi, lo)
}

/// The host part of a device address, or None outside the device network.
pub fn ip_addr(ip: Ipv4Addr) -> Option<u16> {
    let [a, b, hi, lo] = ip.octets();
    ([a, b] == NET).then(|| u16::from_be_bytes([hi, lo]))
}

/// Turn a device name into the DNS label it answers to: lowercase letters,
/// digits and dashes, 63 at most. `Nur's MacBook.local` -> `nur-s-macbook`.
/// Empty if nothing usable is left.
pub fn label(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    let name = name.strip_suffix(".local").unwrap_or(&name);
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() == 63 {
            break;
        }
    }
    out.trim_end_matches('-').to_string()
}

/// Which device a dial target means, if it means one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceRef {
    Label(String),
    Addr(u16),
}

/// Recognize `home-pc.warren` (any case, optional trailing dot) and device
/// addresses. None for everything else, including names below a device.
pub fn device_ref(host: &str) -> Option<DeviceRef> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return ip_addr(ip).map(DeviceRef::Addr);
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let name = host.strip_suffix(DEVICE_DOMAIN)?.strip_suffix('.')?;
    (!name.is_empty() && !name.contains('.')).then(|| DeviceRef::Label(name.to_string()))
}

/// Everything a device needs to know about the network it is on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Network {
    pub hub_version: String,
    pub me: Me,
    pub peers: Vec<Peer>,
    /// How many more there are than the hub could list in one message.
    pub left_out: usize,
    /// Where the hub's dashboard is, see [`dashboard`].
    pub dashboard_url: Option<String>,
    pub dashboard_port: Option<u16>,
}

/// The dashboard's address: the one its owner gave, else its port on the hub, at
/// the address (`HOST:PORT`) that works from here.
pub fn dashboard(hub: &str, url: Option<String>, port: Option<u16>) -> Option<String> {
    url.or_else(|| {
        let host = hub.rsplit_once(':')?.0;
        port.map(|port| format!("http://{host}:{port}"))
    })
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Me {
    pub name: String,
    pub ip: Option<Ipv4Addr>,
    /// May this device use the network, or only share its connection?
    pub access: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    pub name: String,
    /// True for a device, false for an external proxy.
    pub device: bool,
    pub ip: Option<Ipv4Addr>,
    pub online: bool,
    /// Can traffic leave through this one?
    pub exit: bool,
    pub country: Option<String>,
    pub city: Option<String>,
    pub group: Option<String>,
    pub version: Option<String>,
}

impl Network {
    /// Work out which exit a person means: a device or proxy name first, then a
    /// country (or the start of one, if only one matches), then a group.
    pub fn find_exit(&self, want: &str) -> Result<Exit, String> {
        if !self.me.access {
            // The hub shows such a device no others, so nothing below would match.
            return Err("this device may only share its connection; \
                        allow it to use the network in the dashboard"
                .into());
        }
        let want = want.trim();
        if want.eq_ignore_ascii_case("any") {
            return Ok(Exit::Any);
        }
        let bare = match device_ref(want) {
            Some(DeviceRef::Label(name)) => name,
            _ => want.to_string(),
        };
        let wanted_label = label(&bare);
        if let Some(peer) = self.peers.iter().find(|p| {
            p.name.eq_ignore_ascii_case(&bare)
                || (p.device && label(&p.name) == wanted_label)
                || p.ip.is_some_and(|ip| ip.to_string() == want)
        }) {
            if peer.exit {
                return Ok(Exit::Name(peer.name.clone()));
            }
            if !peer.online {
                return Err(format!("{} is offline", peer.name));
            }
            return Err(format!(
                "{} doesn't share its internet connection",
                peer.name
            ));
        }
        if self.me.name.eq_ignore_ascii_case(&bare) {
            return Err(format!("{bare} is this device"));
        }

        let exits = || self.peers.iter().filter(|p| p.exit);
        let lower = want.to_lowercase();
        let mut countries: Vec<&str> = exits()
            .filter_map(|p| p.country.as_deref())
            .filter(|c| c.to_lowercase().starts_with(&lower))
            .collect();
        countries.sort_unstable();
        countries.dedup();
        if let Some(exact) = countries.iter().find(|c| c.eq_ignore_ascii_case(want)) {
            return Ok(Exit::Region(exact.to_string()));
        }
        if let Some(group) = exits()
            .filter_map(|p| p.group.as_deref())
            .find(|g| g.eq_ignore_ascii_case(want))
        {
            return Ok(Exit::Group(group.to_string()));
        }
        let meant = Country::new(want);
        if let Some(name) = exits()
            .filter_map(|p| p.country.as_deref())
            .find(|name| meant.is(name))
        {
            return Ok(Exit::Region(name.to_string()));
        }
        match countries[..] {
            [one] if want.len() >= 3 => Ok(Exit::Region(one.to_string())),
            _ if countries.len() < 2 && self.left_out > 0 => Err(format!(
                "'{want}' isn't on the hub's list, which is too long to have all; \
                 a country or group works"
            )),
            [] | [_] => Err(format!("no device, proxy or country called '{want}'")),
            _ => Err(format!("'{want}' could be {}", countries.join(" or "))),
        }
    }
}

/// How an exit reads to a person: `home-pc`, `anywhere in Japan`.
pub fn describe_exit(exit: &Exit) -> String {
    match exit {
        Exit::Any => "any available device".into(),
        Exit::Name(name) | Exit::Device(name) => name.clone(),
        Exit::Region(country) => format!("any device in {country}"),
        Exit::Group(group) => format!("any device in group {group}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_dns_safe() {
        assert_eq!(label("Nur's MacBook-Pro.local"), "nur-s-macbook-pro");
        assert_eq!(label("DESKTOP-9AF"), "desktop-9af");
        assert_eq!(label("  phone_2  "), "phone-2");
        assert_eq!(label("日本"), "");
        assert_eq!(label(&"x".repeat(80)).len(), 63);
    }

    #[test]
    fn addresses_round_trip_and_stay_in_the_network() {
        assert_eq!(addr_ip(258), Ipv4Addr::new(198, 19, 1, 2));
        assert_eq!(ip_addr(Ipv4Addr::new(198, 19, 1, 2)), Some(258));
        assert_eq!(ip_addr(Ipv4Addr::new(198, 18, 1, 2)), None);
    }

    #[test]
    fn finds_the_dashboard() {
        let at = |url: Option<&str>, port| dashboard("[::1]:7000", url.map(Into::into), port);
        assert_eq!(at(None, Some(9000)), Some("http://[::1]:9000".into()));
        assert_eq!(
            at(Some("https://d.example"), Some(1)).unwrap(),
            "https://d.example"
        );
        // It may be open on the hub alone.
        assert_eq!(at(None, None), None);
    }

    #[test]
    fn recognizes_device_targets() {
        let named = |n: &str| Some(DeviceRef::Label(n.into()));
        assert_eq!(device_ref("home-pc.warren"), named("home-pc"));
        assert_eq!(device_ref("Home-PC.Warren."), named("home-pc"));
        assert_eq!(device_ref("198.19.0.7"), Some(DeviceRef::Addr(7)));
        for other in [
            "warren",
            ".warren",
            "a.b.warren",
            "example.com",
            "xwarren",
            "1.1.1.1",
        ] {
            assert_eq!(device_ref(other), None, "{other}");
        }
    }

    fn peer(name: &str, country: Option<&str>, exit: bool) -> Peer {
        Peer {
            name: name.into(),
            device: true,
            online: true,
            exit,
            country: country.map(Into::into),
            ..Default::default()
        }
    }

    #[test]
    fn finds_exits_by_name_then_country() {
        let mut net = Network {
            peers: vec![
                peer("Home PC", Some("Indonesia"), true),
                peer("phone", Some("Japan"), true),
                peer("india", Some("India"), true),
                peer("laptop", None, false),
            ],
            ..Default::default()
        };
        assert!(net.find_exit("phone").unwrap_err().contains("only share"));
        net.me.access = true;
        net.me.name = "me".into();
        net.peers[1].group = Some("mobile".into());
        assert_eq!(net.find_exit("home-pc"), Ok(Exit::Name("Home PC".into())));
        assert_eq!(
            net.find_exit("home-pc.warren"),
            Ok(Exit::Name("Home PC".into()))
        );
        assert_eq!(net.find_exit("jap"), Ok(Exit::Region("Japan".into())));
        assert_eq!(net.find_exit("mobile"), Ok(Exit::Group("mobile".into())));
        // A device name wins over a country of the same name.
        assert_eq!(net.find_exit("India"), Ok(Exit::Name("india".into())));
        assert_eq!(net.find_exit("any"), Ok(Exit::Any));
        assert!(net.find_exit("ind").unwrap_err().contains("could be"));
        assert_eq!(net.find_exit("jp"), Ok(Exit::Region("Japan".into())));
        assert!(net.find_exit("nl").is_err(), "no exit there");
        net.peers[1].group = Some("jp".into());
        assert_eq!(net.find_exit("JP"), Ok(Exit::Group("jp".into())));
        assert!(net.find_exit("laptop").unwrap_err().contains("share"));
        assert!(net.find_exit("me").unwrap_err().contains("this device"));
        assert!(net.find_exit("mars").is_err());
    }
}
