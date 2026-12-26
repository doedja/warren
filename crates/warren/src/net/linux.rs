//! Linux: a TUN device, `ip` for addresses and routing, and either
//! systemd-resolved or /etc/resolv.conf for names.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use super::{MTU, PREFIX};
use crate::egress::FWMARK;
use crate::peers::RESOLVER;
use crate::service::run_cmd_quiet;
use warren_proto::DEVICE_DOMAIN as DOMAIN;

const NAME: &str = "warren0";

/// Routing table and rule priorities. Any unused numbers; ours match the mark.
const TABLE: &str = "30561";
const PREF_LOCAL: &str = "7760";
const PREF_EXIT: &str = "7761";

const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLV_BACKUP: &str = "/etc/resolv.conf.before-warren";
const RESOLV_HEADER: &str = "# Written by warren, which passes on what isn't its own.\n";
/// What systemd-resolved learned from the networks this computer is on.
const RESOLVED_UPLINKS: &str = "/run/systemd/resolve/resolv.conf";

pub struct Device(AsyncFd<OwnedFd>);

impl Device {
    fn open() -> io::Result<Device> {
        let tun = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;
        // SAFETY: an all-zero ifreq is valid.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (to, from) in request.ifr_name.iter_mut().zip(NAME.bytes()) {
            *to = from as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        // SAFETY: the descriptor is open and TUNSETIFF reads and writes one ifreq.
        if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF as _, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: an OwnedFd keeps the same open descriptor until it is dropped.
        Ok(Device(unsafe { AsyncFd::register(tun.into()) }?))
    }

    pub async fn receive(&self, packet: &mut [u8]) -> io::Result<usize> {
        self.0
            .async_io(Interest::READABLE, |fd| read(fd, packet))
            .await
    }

    /// Take a packet that is already waiting.
    pub fn try_receive(&self, packet: &mut [u8]) -> Option<io::Result<usize>> {
        match read(self.0.get_ref(), packet) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            result => Some(result),
        }
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.0
            .async_io(Interest::WRITABLE, |fd| {
                // SAFETY: the descriptor is open; pointer and length describe `packet`.
                let sent =
                    unsafe { libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
                if sent < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
            .await
    }
}

fn read(fd: &OwnedFd, packet: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the descriptor is open; pointer and length describe `packet`.
    let length = unsafe { libc::read(fd.as_raw_fd(), packet.as_mut_ptr().cast(), packet.len()) };
    usize::try_from(length).map_err(|_| io::Error::last_os_error())
}

/// How this computer looks up names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Resolver {
    /// systemd-resolved, which knows resolvers per interface.
    Resolved,
    /// Programs read /etc/resolv.conf.
    File,
}

pub struct System {
    resolver: Resolver,
    /// None until the first call to `direct`.
    exit: Option<bool>,
    /// The setting for reverse-path filtering to put back.
    rp_filter: Option<String>,
}

/// Can the interface work here? Says why not.
pub fn check() -> Result<(), String> {
    if !crate::service::is_admin() {
        return Err(super::NEEDS_ADMIN.into());
    }
    if !Path::new("/dev/net/tun").exists() {
        return Err("this system has no TUN support (/dev/net/tun)".into());
    }
    if !run_cmd_quiet("ip", &["-V"]) {
        return Err("the `ip` command is missing; install iproute2".into());
    }
    Ok(())
}

/// The interface behind the default route. The mark does its work here, and
/// follows whatever network is current.
pub fn physical_interface() -> Option<u32> {
    None
}

/// Undo what a run that ended badly left behind. The interface and its routes
/// went away with the process.
pub fn clean_up() {
    stop_routing();
    restore_resolv_conf();
}

impl System {
    pub fn start(ip: Ipv4Addr) -> Result<(System, Device)> {
        let device = Device::open().context("create the network interface")?;
        // Not for NetworkManager and friends to configure.
        let address = format!("{ip}/{PREFIX}");
        run("ip", &["address", "add", &address, "dev", NAME])?;
        let mtu = MTU.to_string();
        run("ip", &["link", "set", NAME, "mtu", &mtu, "up"])?;
        let resolved = resolv_conf_is_resolved() && run_cmd_quiet("resolvectl", &["status"]);
        let system = System {
            resolver: if resolved {
                Resolver::Resolved
            } else {
                Resolver::File
            },
            exit: None,
            rp_filter: None,
        };
        Ok((system, device))
    }

    pub fn name(&self) -> &str {
        NAME
    }

    /// Send all traffic to the interface, or only what is for devices. Called
    /// again every few seconds to keep it so.
    pub fn direct(&mut self, exit: bool) -> Result<()> {
        if self.exit != Some(exit) {
            if exit {
                self.start_routing()?;
            } else {
                self.end_routing();
            }
            if self.resolver == Resolver::Resolved {
                let resolver = RESOLVER.to_string();
                run("resolvectl", &["dns", NAME, &resolver])?;
                // Without "~", also a search domain: `ssh home-pc` works. "~."
                // claims every other name as well.
                let domains: &[&str] = if exit { &[DOMAIN, "~."] } else { &[DOMAIN] };
                run("resolvectl", &[&["domain", NAME], domains].concat())?;
                let default = if exit { "yes" } else { "no" };
                run("resolvectl", &["default-route", NAME, default])?;
                run_cmd_quiet("resolvectl", &["flush-caches"]);
            }
            self.exit = Some(exit);
        }
        if self.resolver == Resolver::File {
            claim_resolv_conf().context("update /etc/resolv.conf")?;
        }
        Ok(())
    }

    pub fn stop(&mut self) {
        self.end_routing();
        if self.resolver == Resolver::File {
            restore_resolv_conf();
        }
    }

    /// Everything without the mark goes to the interface, except what a more
    /// specific route covers: the local network, containers, other VPNs.
    fn start_routing(&mut self) -> Result<()> {
        stop_routing();
        // Replies come back on an interface the routes don't point at; only the
        // loose form of this check allows that.
        let strict = |path: &fs::DirEntry| {
            fs::read_to_string(path.path().join("rp_filter")).is_ok_and(|v| v.trim() == "1")
        };
        let conf = "/proc/sys/net/ipv4/conf";
        if fs::read_dir(conf).is_ok_and(|mut dir| dir.any(|e| e.is_ok_and(|e| strict(&e)))) {
            let all = format!("{conf}/all/rp_filter");
            self.rp_filter = fs::read_to_string(&all).ok();
            let _ = fs::write(&all, "2");
        }
        keep_inbound();
        run(
            "ip",
            &["route", "add", "default", "dev", NAME, "table", TABLE],
        )?;
        let mark = FWMARK.to_string();
        for family in ["-4", "-6"] {
            if family == "-6" {
                // Exits carry IPv4. Refused at once, programs switch to it;
                // let through, they would go around the exit.
                let route = [
                    "-6",
                    "route",
                    "add",
                    "unreachable",
                    "default",
                    "table",
                    TABLE,
                ];
                if !run_cmd_quiet("ip", &route) {
                    // This system has no IPv6 to turn away.
                    continue;
                }
            }
            let rule = [family, "rule", "add", "pref"];
            let local = [PREF_LOCAL, "table", "main", "suppress_prefixlength", "0"];
            run("ip", &[&rule[..], &local].concat())?;
            let exit = [PREF_EXIT, "not", "fwmark", &mark, "table", TABLE];
            run("ip", &[&rule[..], &exit].concat())?;
        }
        Ok(())
    }

    fn end_routing(&mut self) {
        if self.exit == Some(true) {
            stop_routing();
        }
        if let Some(value) = self.rp_filter.take() {
            let _ = fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", value);
        }
    }
}

fn stop_routing() {
    for family in ["-4", "-6"] {
        for pref in [PREF_LOCAL, PREF_EXIT] {
            // Until there is none: a crash could have left more than one.
            while run_cmd_quiet("ip", &[family, "rule", "del", "pref", pref]) {}
        }
        run_cmd_quiet("ip", &[family, "route", "flush", "table", TABLE]);
    }
    nft("delete table inet warren");
}

/// Answer connections that came in from outside the way they came. Otherwise
/// using an exit would cut off the ssh session it was typed in, and every
/// server on this computer. (Answers of containers and virtual machines arrive
/// here from their own interface.)
fn keep_inbound() {
    let rules = format!(
        "table inet warren {{
            chain arriving {{
                type filter hook prerouting priority mangle;
                iifname != {{ \"{NAME}\", \"lo\" }} ct direction original ct mark set {FWMARK}
                ct direction reply ct mark {FWMARK} meta mark set {FWMARK}
            }}
            chain leaving {{
                type route hook output priority mangle;
                ct direction reply ct mark {FWMARK} meta mark set {FWMARK}
            }}
        }}"
    );
    if !nft(&rules) {
        tracing::warn!(
            "could not add firewall rules (is nftables installed?); while an exit is in use, \
             connections to this computer from outside won't work"
        );
    }
}

fn nft(rules: &str) -> bool {
    use std::io::Write;
    let child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return false };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(rules.as_bytes());
    }
    child.wait().is_ok_and(|status| status.success())
}

/// Run a command that has to work, with what it said if it doesn't.
fn run(command: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(command)
        .args(args)
        .output()
        .with_context(|| format!("run {command}"))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("{command} {}: {}", args.join(" "), said.trim());
    }
    Ok(())
}

/// Do programs that read resolv.conf end up at systemd-resolved?
fn resolv_conf_is_resolved() -> bool {
    fs::read_to_string(RESOLV_CONF).is_ok_and(|text| {
        nameservers(&text)
            .iter()
            .any(|ip| matches!(ip, IpAddr::V4(ip) if ip.octets()[..3] == [127, 0, 0] && ip.octets()[3] >= 53))
    })
}

fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        // An IPv6 one may name its interface: fe80::1%eth0.
        .filter_map(|rest| rest.trim().split('%').next()?.parse().ok())
        .collect()
}

/// The resolvers this computer would use without warren.
pub fn resolvers() -> Vec<IpAddr> {
    [RESOLV_BACKUP, RESOLVED_UPLINKS, RESOLV_CONF]
        .iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .map(|text| nameservers(&text))
        .find(|found| !found.is_empty())
        .unwrap_or_default()
}

/// Our resolv.conf, keeping the search domains and options of the original.
fn our_resolv_conf(original: &str) -> String {
    let mut text = format!("{RESOLV_HEADER}nameserver {RESOLVER}\n");
    let mut search = vec![DOMAIN];
    for line in original.lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("search" | "domain") => search.extend(words),
            Some("options") => {
                text.push_str(line);
                text.push('\n');
            }
            _ => {}
        }
    }
    text.push_str(&format!("search {}\n", search.join(" ")));
    text
}

/// Make /etc/resolv.conf name our resolver, saving what it said. Whoever owns
/// it may write it again when the network changes; then that is the original.
fn claim_resolv_conf() -> io::Result<()> {
    let current = fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    if current.starts_with(RESOLV_HEADER) {
        return Ok(());
    }
    let ours = our_resolv_conf(&current);
    // Removed, not overwritten: it may be a link to someone's file.
    let _ = fs::remove_file(RESOLV_BACKUP);
    match fs::read_link(RESOLV_CONF) {
        // A link into a file some program manages: put ours in its place.
        Ok(target) => {
            std::os::unix::fs::symlink(target, RESOLV_BACKUP)?;
            fs::remove_file(RESOLV_CONF)?;
        }
        Err(_) => fs::write(RESOLV_BACKUP, &current)?,
    }
    // In place, since in a container it may be a mount that can't be replaced.
    fs::write(RESOLV_CONF, ours)
}

fn restore_resolv_conf() {
    let ours = fs::read_to_string(RESOLV_CONF).is_ok_and(|text| text.starts_with(RESOLV_HEADER));
    if ours {
        match fs::read_link(RESOLV_BACKUP) {
            Ok(target) => {
                let _ = fs::remove_file(RESOLV_CONF);
                let _ = std::os::unix::fs::symlink(target, RESOLV_CONF);
            }
            Err(_) => {
                if let Ok(original) = fs::read(RESOLV_BACKUP) {
                    let _ = fs::write(RESOLV_CONF, original);
                }
            }
        }
    }
    let _ = fs::remove_file(RESOLV_BACKUP);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_rest_of_resolv_conf() {
        let original = "# by someone\nsearch corp.example\noptions ndots:2\n\
                        nameserver 10.0.0.1\nnameserver fe80::1%eth0\n";
        assert_eq!(
            our_resolv_conf(original),
            format!(
                "{RESOLV_HEADER}nameserver 198.19.0.1\noptions ndots:2\n\
                 search warren corp.example\n"
            )
        );
        assert_eq!(
            nameservers(original),
            [
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
    }
}
