//! macOS: a utun device, `ifconfig` and `route` for addresses and routing, and
//! `scutil`, the system's store of network settings, for names.

use std::ffi::CString;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Stdio;

use anyhow::{Context, Result};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use warren_proto::DEVICE_DOMAIN as DOMAIN;

use super::{MTU, PREFIX};
use crate::files;
use crate::peers::RESOLVER;
use crate::service::run_cmd_quiet;

/// Our entry among the system's network services.
const DNS_KEY: &str = "State:/Network/Service/warren/DNS";

/// Together all of IPv4, and each more specific than the default route, which
/// can then stay as it is. Likewise for IPv6.
///
/// Not from 0.0.0.0 and ::, though. For a socket bound to a network interface,
/// the system finds the default route by looking up just that address, and has to
/// find the real one: our own connections depend on it.
const ALL: [&str; 8] = [
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/5",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/2",
    "128.0.0.0/1",
];
const ALL_V6: [&str; 9] = [
    "64:ff9b::/96", // IPv4 addresses, on networks that translate
    "100::/8",
    "200::/7",
    "400::/6",
    "800::/5",
    "1000::/4",
    "2000::/3",
    "4000::/2",
    "8000::/1",
];

/// Every packet is preceded by its address family, in network byte order.
const HEADER: usize = 4;
const IPV4: [u8; HEADER] = [0, 0, 0, libc::AF_INET as u8];

pub struct Device(AsyncFd<OwnedFd>);

/// Turn a C return value into an io::Result.
fn check_c(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

impl Device {
    /// Open the next free utun interface. Returns its name as well.
    fn open() -> io::Result<(Device, String)> {
        // SAFETY: plain call; the result is checked and then owned.
        let fd = unsafe {
            OwnedFd::from_raw_fd(check_c(libc::socket(
                libc::PF_SYSTEM,
                libc::SOCK_DGRAM,
                libc::SYSPROTO_CONTROL,
            ))?)
        };
        let raw = fd.as_raw_fd();
        // SAFETY: all-zero is a valid value for these plain C structs, and every
        // call gets a pointer to a live value with that value's size.
        let name = unsafe {
            let mut info: libc::ctl_info = std::mem::zeroed();
            for (to, from) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
                *to = *from as libc::c_char;
            }
            check_c(libc::ioctl(raw, libc::CTLIOCGINFO, &mut info))?;

            let mut address: libc::sockaddr_ctl = std::mem::zeroed();
            address.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
            address.sc_family = libc::AF_SYSTEM as u8;
            address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            address.sc_id = info.ctl_id;
            address.sc_unit = 0; // the next free one
            check_c(libc::connect(
                raw,
                (&raw const address).cast(),
                size_of_val(&address) as libc::socklen_t,
            ))?;

            let mut name = [0u8; 64];
            let mut length = name.len() as libc::socklen_t;
            check_c(libc::getsockopt(
                raw,
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr().cast(),
                &mut length,
            ))?;
            check_c(libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC))?;
            check_c(libc::fcntl(raw, libc::F_SETFL, libc::O_NONBLOCK))?;
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            String::from_utf8_lossy(&name[..end]).into_owned()
        };
        // SAFETY: an OwnedFd keeps the same open descriptor until it is dropped.
        Ok((Device(unsafe { AsyncFd::register(fd) }?), name))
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
                let parts = [io::IoSlice::new(&IPV4), io::IoSlice::new(packet)];
                // SAFETY: IoSlice has the layout of iovec, and both parts outlive
                // the call.
                let sent = unsafe { libc::writev(fd.as_raw_fd(), parts.as_ptr().cast(), 2) };
                if sent < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
            .await
    }
}

fn read(fd: &OwnedFd, packet: &mut [u8]) -> io::Result<usize> {
    let mut header = [0u8; HEADER];
    let mut parts = [
        io::IoSliceMut::new(&mut header),
        io::IoSliceMut::new(packet),
    ];
    // SAFETY: IoSliceMut has the layout of iovec, and both parts outlive the call.
    let length = unsafe { libc::readv(fd.as_raw_fd(), parts.as_mut_ptr().cast(), 2) };
    match usize::try_from(length) {
        Ok(length) => Ok(length.saturating_sub(HEADER)),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

pub struct System {
    name: String,
    /// None until the first call to `direct`.
    exit: Option<bool>,
}

/// Can the interface work here? Says why not.
pub fn check() -> Result<(), String> {
    if !crate::service::is_admin() {
        return Err(super::NEEDS_ADMIN.into());
    }
    Ok(())
}

/// Undo what a run that ended badly left behind. Routes went away with the
/// interface.
pub fn clean_up() {
    let _ = scutil(&format!("remove {DNS_KEY}\n"));
}

impl System {
    pub fn start(ip: Ipv4Addr) -> Result<(System, Device)> {
        let (device, name) = Device::open().context("create the network interface")?;
        let (ip, mtu) = (ip.to_string(), MTU.to_string());
        run(
            "ifconfig",
            &[
                &name,
                "inet",
                &ip,
                &ip,
                "netmask",
                "255.255.255.255",
                "mtu",
                &mtu,
                "up",
            ],
        )?;
        // Without an address of its own kind, it takes no routes for IPv6, not even
        // ones that refuse it. One like this doesn't look like a way out to programs.
        let local = format!("fe80::1%{name}");
        run(
            "ifconfig",
            &[&name, "inet6", &local, "prefixlen", "64", "alias"],
        )?;
        let [a, b, ..] = RESOLVER.octets();
        let network = format!("{a}.{}.0.0/{PREFIX}", b & 0xFE);
        add_route("-inet", &network, &name, &[])?;
        Ok((System { name, exit: None }, device))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Send all traffic to the interface, or only what is for devices. Called
    /// again every few seconds to keep it so.
    pub fn direct(&mut self, exit: bool) -> Result<()> {
        if self.exit == Some(exit) {
            return Ok(());
        }
        let interface = ["-interface", &self.name];
        for network in ALL {
            if exit {
                add_route("-inet", network, &self.name, &[])?;
            } else {
                let route = ["-q", "-n", "delete", "-inet", "-net", network];
                run_cmd_quiet("route", &[&route[..], &interface].concat());
            }
        }
        // Exits carry IPv4. Refused at once, programs switch to it; let through,
        // they would go around the exit. The routes are on our interface since
        // ones on loopback would also stop sockets bound to the real one.
        for network in ALL_V6 {
            if exit {
                add_route("-inet6", network, &self.name, &["-reject"])?;
            } else {
                let route = ["-q", "-n", "delete", "-inet6", "-net", network];
                run_cmd_quiet("route", &[&route[..], &interface].concat());
            }
        }
        // An empty match means every name. The search domain makes a bare
        // `ssh home-pc` work.
        let matches = if exit { "\"\"" } else { DOMAIN };
        scutil(&format!(
            "d.init\n\
             d.add ServerAddresses * {RESOLVER}\n\
             d.add SearchDomains * {DOMAIN}\n\
             d.add SupplementalMatchDomains * {matches} {DOMAIN}\n\
             set {DNS_KEY}\n"
        ))
        .context("tell macOS about our resolver")?;
        run_cmd_quiet("dscacheutil", &["-flushcache"]);
        run_cmd_quiet("killall", &["-HUP", "mDNSResponder"]);
        super::check_ipv6(exit)?;
        self.exit = Some(exit);
        Ok(())
    }

    pub fn stop(&mut self) {
        clean_up();
        run_cmd_quiet("killall", &["-HUP", "mDNSResponder"]);
    }
}

fn add_route(family: &str, network: &str, interface: &str, flags: &[&str]) -> Result<()> {
    let route = ["-q", "-n", "add", family, "-net", network];
    let args = [&route[..], &["-interface", interface], flags].concat();
    run("route", &args)
}

/// Run a command that has to work, with what it said if it doesn't. (`route`
/// reports success either way, so what it said decides.)
fn run(command: &str, args: &[&str]) -> Result<()> {
    let output = files::command(command)
        .args(args)
        .output()
        .with_context(|| format!("run {command}"))?;
    let said = String::from_utf8_lossy(&output.stderr);
    let said = said.trim();
    if !output.status.success() || (command == "route" && !said.is_empty()) {
        anyhow::bail!("{command} {}: {said}", args.join(" "));
    }
    Ok(())
}

/// Feed commands to scutil and return what it prints.
fn scutil(commands: &str) -> io::Result<String> {
    let mut child = files::command("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(commands.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The value of `key : value` in scutil's output.
fn field<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        let (name, value) = line.split_once(" : ")?;
        (name.trim() == key).then(|| value.trim())
    })
}

/// What the system says about the network behind the default route. It keeps this
/// apart from the routes themselves, so ours don't confuse it. Some networks have
/// only IPv6.
fn primary(key: &str) -> Option<String> {
    ["IPv4", "IPv6"].iter().find_map(|kind| {
        let output = scutil(&format!("show State:/Network/Global/{kind}\n")).ok()?;
        field(&output, key).map(str::to_string)
    })
}

/// The interface behind the default route.
pub fn physical_interface() -> Option<u32> {
    let name = CString::new(primary("PrimaryInterface")?).ok()?;
    // SAFETY: a valid C string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// The resolvers this computer would use without warren: set by hand, else what
/// the network announced.
pub fn resolvers() -> Vec<IpAddr> {
    let Some(service) = primary("PrimaryService") else {
        return Vec::new();
    };
    ["Setup", "State"]
        .iter()
        .filter_map(|kind| scutil(&format!("show {kind}:/Network/Service/{service}/DNS\n")).ok())
        .map(|output| servers(&output))
        .find(|found| !found.is_empty())
        .unwrap_or_default()
}

/// The addresses under `ServerAddresses : <array> {` in scutil's output.
fn servers(output: &str) -> Vec<IpAddr> {
    output
        .lines()
        .skip_while(|line| !line.trim().starts_with("ServerAddresses"))
        .skip(1)
        .take_while(|line| line.trim() != "}")
        .filter_map(|line| {
            line.split_once(" : ")?
                .1
                .trim()
                .split('%')
                .next()?
                .parse()
                .ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_scutil() {
        let output = "<dictionary> {\n  DomainName : lan\n  ServerAddresses : <array> {\n    \
                      0 : 192.168.1.1\n    1 : fe80::1%en0\n  }\n  PrimaryInterface : en0\n}\n";
        assert_eq!(field(output, "PrimaryInterface"), Some("en0"));
        assert_eq!(field(output, "PrimaryService"), None);
        assert_eq!(
            servers(output),
            [
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
        assert!(servers("  No such key\n").is_empty());
    }
}
